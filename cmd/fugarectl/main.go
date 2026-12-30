// Command fugarectl is the local administration tool for fugare-center.
//
// It opens the center SQLite database directly, so it can reset a forgotten
// administrator password without a running server or an existing session.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/fugare/fugare/internal/admin"
	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/version"
)

const (
	dbPathEnv = "FUGARE_DB_PATH"

	usageText = `fugarectl - fugare 管理命令行工具

用法:
  fugarectl [--db 路径] [命令]

命令:
  passwd      重置管理员密码（不需要旧密码）
  show        显示管理员账号信息
  token create 创建一次性 agent 注册 token
  update      从发布地址自动更新 center 与 fugarectl
  menu        进入交互式菜单（默认命令）
  version     显示版本号

选项:
  --db 路径    fugare-center 的 SQLite 数据库路径
               默认使用 $FUGARE_DB_PATH，未设置时为 ./fugare-center.db
               必须与运行中的 center 使用的 -db / FUGARE_DB_PATH 一致
  --create    仅在 passwd 时有效：数据库文件不存在时新建并创建管理员
               （默认拒绝不存在的数据库，避免在错误目录里改错库）
  -h, --help   显示此帮助

示例:
  fugarectl                                  # 打开交互式菜单
  fugarectl passwd --db /var/lib/fugare/fugare-center.db
  fugarectl passwd --username admin
  fugarectl passwd --db ./new.db --create
  fugarectl token create --db /var/lib/fugare/fugare-center.db --ttl 24h
  fugarectl token create --db /var/lib/fugare/fugare-center.db --ttl never --raw
  fugarectl update --config /etc/fugare/update.json --check
`
)

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "fugarectl:", err)
		os.Exit(1)
	}
}

func defaultDBPath() string {
	if p := os.Getenv(dbPathEnv); p != "" {
		return p
	}
	return "fugare-center.db"
}

// cli holds the shared I/O state for one invocation.
type cli struct {
	dbPath string
	in     *bufio.Reader
	inFile *os.File
	out    io.Writer
	errOut io.Writer
}

// run executes fugarectl with args. stdin is passed separately so tests can
// supply scripts; inFile is used for terminal detection when stdin is an
// *os.File.
func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	dbDefault := defaultDBPath()
	var dbPath string
	var showVersion bool

	global := flag.NewFlagSet("fugarectl", flag.ContinueOnError)
	global.SetOutput(stderr)
	global.StringVar(&dbPath, "db", dbDefault, "SQLite database path (env FUGARE_DB_PATH)")
	global.BoolVar(&showVersion, "version", false, "print version and exit")
	global.Usage = func() {}
	// Accept both --db and -db before the command; Go's flag package handles
	// one or two dashes for each defined flag.
	if err := global.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, usageText)
			return nil
		}
		return err
	}
	if showVersion {
		fmt.Fprintln(stdout, version.String())
		return nil
	}

	cmd := "menu"
	if global.NArg() > 0 {
		cmd = global.Arg(0)
	}
	rest := global.Args()
	if len(rest) > 0 {
		rest = rest[1:]
	}

	c := &cli{dbPath: dbPath, in: bufio.NewReader(stdin), out: stdout, errOut: stderr}
	if f, ok := stdin.(*os.File); ok {
		c.inFile = f
	}

	switch cmd {
	case "menu":
		return c.menu(ctx, rest)
	case "passwd":
		return c.passwd(ctx, rest)
	case "show":
		return c.show(ctx, rest)
	case "token":
		return c.token(ctx, rest)
	case "update":
		return c.update(ctx, rest)
	case "version":
		fmt.Fprintln(stdout, version.String())
		return nil
	case "help":
		fmt.Fprint(stdout, usageText)
		return nil
	default:
		return fmt.Errorf("未知命令 %q（使用 fugarectl --help 查看帮助）", cmd)
	}
}

// bindDBFlag adds a --db flag to a subcommand flag set, sharing dbPath.
func (c *cli) bindDBFlag(fs *flag.FlagSet) {
	fs.StringVar(&c.dbPath, "db", c.dbPath, "SQLite database path (env FUGARE_DB_PATH)")
}

func (c *cli) passwd(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("passwd", flag.ContinueOnError)
	fs.SetOutput(c.errOut)
	c.bindDBFlag(fs)
	username := fs.String("username", "", "要重置密码的管理员用户名（默认使用现有管理员）")
	create := fs.Bool("create", false, "数据库文件不存在时新建数据库并创建管理员")
	fs.Usage = func() {
		fmt.Fprintln(c.errOut, "用法: fugarectl passwd [--db 路径] [--username 用户名] [--create]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("passwd 不接受多余参数: %s", strings.Join(fs.Args(), " "))
	}
	return admin.ResetPassword(ctx, admin.ResetPasswordOptions{
		DBPath:        c.dbPath,
		Username:      *username,
		AllowCreate:   *create,
		Out:           c.out,
		ErrOut:        c.errOut,
		ReadSecret:    c.readSecret,
		IsInteractive: c.isInteractive,
	})
}

// token creates enrollment tokens directly from the center database. It is
// used by the one-command center installer to enroll the local agent without a
// browser session (the web login requires a captcha).
func (c *cli) token(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "create" {
		return errors.New("用法: fugarectl token create [--db 路径] [--ttl 24h|7d|never] [--created-by 标识] [--raw] [--create]")
	}
	fs := flag.NewFlagSet("token create", flag.ContinueOnError)
	fs.SetOutput(c.errOut)
	c.bindDBFlag(fs)
	ttlText := fs.String("ttl", "24h", "token 有效期，例如 24h、7d；never 表示永不过期")
	createdBy := fs.String("created-by", audit.AuditActorCLI, "创建者标识")
	raw := fs.Bool("raw", false, "仅输出 token 明文，便于脚本读取")
	create := fs.Bool("create", false, "数据库文件不存在时新建数据库")
	fs.Usage = func() {
		fmt.Fprintln(c.errOut, "用法: fugarectl token create [--db 路径] [--ttl 24h|7d|never] [--created-by 标识] [--raw] [--create]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("token create 不接受多余参数: %s", strings.Join(fs.Args(), " "))
	}

	return admin.CreateEnrollmentToken(ctx, admin.CreateTokenOptions{
		DBPath:      c.dbPath,
		TTL:         *ttlText,
		CreatedBy:   *createdBy,
		AllowCreate: *create,
		Raw:         *raw,
		Out:         c.out,
		ErrOut:      c.errOut,
	})
}

func (c *cli) isInteractive() bool {
	return c.inFile != nil && isTerminal(c.inFile)
}

// readSecret reads one line from input, disabling terminal echo when stdin is
// a terminal. Prompts are only printed for terminals so piped input stays
// clean for scripts.
func (c *cli) readSecret(prompt string) (string, error) {
	if !c.isInteractive() {
		line, err := c.readLine()
		if err != nil {
			return "", err
		}
		return line, nil
	}
	fmt.Fprint(c.out, prompt)
	restore, err := disableEcho(c.inFile)
	if err != nil {
		// Fall back to visible input if the terminal cannot be configured.
		return c.readLine()
	}
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		select {
		case <-sigCh:
			restore()
			os.Exit(130)
		case <-done:
		}
	}()
	line, readErr := c.readLine()
	signal.Stop(sigCh)
	close(done)
	restore()
	fmt.Fprintln(c.out)
	if readErr != nil {
		return "", readErr
	}
	return line, nil
}

func (c *cli) readLine() (string, error) {
	line, err := c.in.ReadString('\n')
	if err != nil {
		if errors.Is(err, io.EOF) && line != "" {
			return strings.TrimRight(line, "\r\n"), nil
		}
		if errors.Is(err, io.EOF) {
			return "", io.EOF
		}
		return "", fmt.Errorf("读取输入: %w", err)
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func (c *cli) show(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("show", flag.ContinueOnError)
	fs.SetOutput(c.errOut)
	c.bindDBFlag(fs)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("show 不接受多余参数: %s", strings.Join(fs.Args(), " "))
	}
	return admin.Show(ctx, c.dbPath, c.out)
}

func (c *cli) menu(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("menu", flag.ContinueOnError)
	fs.SetOutput(c.errOut)
	c.bindDBFlag(fs)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("menu 不接受多余参数: %s", strings.Join(fs.Args(), " "))
	}
	for {
		fmt.Fprintln(c.out)
		fmt.Fprintln(c.out, "========================================")
		fmt.Fprintln(c.out, " fugare 管理工具")
		fmt.Fprintln(c.out, "========================================")
		fmt.Fprintf(c.out, " 数据库: %s\n", c.dbPath)
		fmt.Fprintln(c.out, " 1) 修改管理员密码")
		fmt.Fprintln(c.out, " 2) 查看管理员账号")
		fmt.Fprintln(c.out, " 3) 退出")
		fmt.Fprint(c.out, "请输入编号: ")
		choice, err := c.readLine()
		if err != nil {
			if errors.Is(err, io.EOF) {
				fmt.Fprintln(c.out)
				return nil
			}
			return err
		}
		switch strings.TrimSpace(choice) {
		case "1":
			if err := admin.ResetPassword(ctx, admin.ResetPasswordOptions{
				DBPath:        c.dbPath,
				Out:           c.out,
				ErrOut:        c.errOut,
				ReadSecret:    c.readSecret,
				IsInteractive: c.isInteractive,
			}); err != nil {
				fmt.Fprintf(c.errOut, "错误: %v\n", err)
			}
		case "2":
			if err := c.show(ctx, nil); err != nil {
				fmt.Fprintf(c.errOut, "错误: %v\n", err)
			}
		case "3", "q", "quit", "exit":
			return nil
		case "":
		default:
			fmt.Fprintf(c.out, "无效编号 %q，请输入 1-3\n", strings.TrimSpace(choice))
		}
	}
}
