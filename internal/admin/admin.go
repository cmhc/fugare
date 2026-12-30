// Package admin implements the center administration operations used by the
// fugarectl command: opening the SQLite database safely, querying the
// administrator account, resetting its password, issuing enrollment tokens,
// and writing the corresponding audit entries.
package admin

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/authpolicy"
	"github.com/fugare/fugare/internal/store"
)

// openStore opens the center database. Unless allowCreate is true, a missing
// database file is rejected instead of silently creating a new one: running
// fugarectl from the wrong directory (for example inside dist/) would otherwise
// create a second database and reset a password the running center never reads.
func openStore(dbPath string, allowCreate bool) (*store.Store, string, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, "", errors.New("数据库路径不能为空")
	}
	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, "", fmt.Errorf("解析数据库路径 %q: %w", dbPath, err)
	}
	info, statErr := os.Stat(absPath)
	if errors.Is(statErr, os.ErrNotExist) {
		if !allowCreate {
			return nil, "", fmt.Errorf("数据库文件不存在: %s\n请用 --db 指定 fugare-center 实际使用的数据库路径（与 center 启动时的 -db 或 FUGARE_DB_PATH 一致）；确认要新建数据库时在 passwd 命令加 --create", absPath)
		}
	} else if statErr != nil {
		return nil, "", fmt.Errorf("检查数据库 %s: %w", absPath, statErr)
	} else if info.IsDir() {
		return nil, "", fmt.Errorf("数据库路径是目录: %s", absPath)
	}
	st, err := store.Open(absPath)
	if err != nil {
		return nil, "", fmt.Errorf("打开数据库 %s: %w", absPath, err)
	}
	return st, absPath, nil
}

// ParseTokenTTL parses the --ttl flag value for an enrollment token. It accepts
// Go duration strings, a positive "<days>d" shorthand, and "never".
func ParseTokenTTL(value string) (time.Duration, error) {
	value = strings.TrimSpace(value)
	if strings.EqualFold(value, "never") {
		return store.NeverExpiresTokenTTL, nil
	}
	if strings.HasSuffix(value, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(value, "d"))
		if err == nil && days > 0 {
			const maxDays = int64(^uint64(0)>>1) / int64(24*time.Hour)
			if int64(days) > maxDays {
				return 0, fmt.Errorf("无效的有效期 %q（超出最大范围）", value)
			}
			ttl := time.Duration(int64(days) * int64(24*time.Hour))
			if ttl <= 0 {
				return 0, fmt.Errorf("无效的有效期 %q（超出最大范围）", value)
			}
			return ttl, nil
		}
	}
	ttl, err := time.ParseDuration(value)
	if err != nil || ttl <= 0 {
		return 0, fmt.Errorf("无效的有效期 %q（示例: 24h、7d、never）", value)
	}
	return ttl, nil
}

// FindAdmin resolves the administrator by username, or returns the existing
// administrator when username is empty. It returns found=false when no
// administrator exists yet.
func FindAdmin(ctx context.Context, st *store.Store, username string) (user store.User, found bool, err error) {
	if username != "" {
		user, err = st.GetUserByUsername(ctx, username)
		if err == nil {
			return user, true, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return store.User{}, false, err
		}
		first, firstErr := st.GetFirstUser(ctx)
		if errors.Is(firstErr, sql.ErrNoRows) {
			return store.User{}, false, nil
		}
		if firstErr != nil {
			return store.User{}, false, firstErr
		}
		return store.User{}, false, fmt.Errorf("管理员 %q 不存在（当前管理员为 %q）", username, first.Username)
	}
	user, err = st.GetFirstUser(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return store.User{}, false, nil
	}
	if err != nil {
		return store.User{}, false, err
	}
	return user, true, nil
}

// ResetPasswordOptions configures one password reset/creation operation.
type ResetPasswordOptions struct {
	DBPath      string
	Username    string
	AllowCreate bool
	Out         io.Writer
	ErrOut      io.Writer
	// ReadSecret reads one password line. Prompts are printed by the caller's
	// interactive implementation.
	ReadSecret    func(prompt string) (string, error)
	IsInteractive func() bool
}

// ResetPassword prompts for a new password, updates the administrator account,
// deletes existing sessions, and records an audit entry. When no
// administrator exists yet, it creates one with the provided password.
func ResetPassword(ctx context.Context, opts ResetPasswordOptions) (retErr error) {
	if opts.Out == nil {
		opts.Out = io.Discard
	}
	if opts.ErrOut == nil {
		opts.ErrOut = io.Discard
	}
	st, dbPath, err := openStore(opts.DBPath, opts.AllowCreate)
	if err != nil {
		return err
	}
	defer func() {
		if err := st.Close(); err != nil && retErr == nil {
			retErr = fmt.Errorf("关闭数据库: %w", err)
		}
	}()

	username := strings.TrimSpace(opts.Username)
	user, found, err := FindAdmin(ctx, st, username)
	if err != nil {
		return err
	}

	if found {
		fmt.Fprintf(opts.Out, "正在重置管理员 %q 的密码（数据库: %s）\n", user.Username, dbPath)
	}
	// An existing user must be read before the new password is checked against
	// the current hash. A fresh database will get username or the default.
	createUsername := username
	if createUsername == "" {
		createUsername = "admin"
	}

	pw, err := promptNewPassword(opts, found, &user)
	if err != nil {
		return err
	}

	if !found {
		res, err := application.NewAdminBootstrapService(st, nil).ResetPassword(ctx, application.AdminBootstrapResetInput{
			Username: createUsername,
			Password: pw,
			Actor:    audit.AuditActorCLI,
		})
		if err != nil {
			return fmt.Errorf("创建管理员: %w", err)
		}
		if res.Created {
			fmt.Fprintf(opts.Out, "已创建管理员 %q 并设置密码（数据库: %s），请立即保存登录。\n", res.User.Username, dbPath)
			return nil
		}
		// Another process created the administrator between our lookup and
		// the reset transaction; that account's password was updated so the
		// entered password still wins.
		fmt.Fprintf(opts.Out, "已更新管理员 %q 的密码（数据库: %s），原有登录会话已失效。\n", res.User.Username, dbPath)
		return nil
	}

	if err := application.NewAdminService(st, nil).ResetPassword(ctx, application.ResetAdminPasswordInput{
		UserID:   user.ID,
		Password: pw,
		Actor:    audit.AuditActorCLI,
	}); err != nil {
		return err
	}
	fmt.Fprintf(opts.Out, "已更新管理员 %q 的密码（数据库: %s），原有登录会话已失效。\n", user.Username, dbPath)
	return nil
}

func promptNewPassword(opts ResetPasswordOptions, hasCurrent bool, user *store.User) (string, error) {
	interactive := opts.IsInteractive != nil && opts.IsInteractive()
	prompt := fmt.Sprintf("新密码（至少 %d 个字符）: ", authpolicy.MinAdminPasswordLength)
	for {
		pw, err := opts.ReadSecret(prompt)
		if err != nil {
			return "", err
		}
		if err := validateNewPassword(pw); err != nil {
			fmt.Fprintln(opts.Out, err)
			if !interactive {
				return "", err
			}
			continue
		}
		if hasCurrent && user != nil {
			ok, err := store.VerifyPassword(user.PasswordHash, pw)
			if err == nil && ok {
				msg := "新密码不能与当前密码相同"
				fmt.Fprintln(opts.Out, msg)
				if !interactive {
					return "", errors.New(msg)
				}
				continue
			}
		}
		confirm, err := opts.ReadSecret("再次输入新密码: ")
		if err != nil {
			return "", err
		}
		if pw != confirm {
			msg := "两次输入的密码不一致"
			fmt.Fprintln(opts.Out, msg)
			if !interactive {
				return "", errors.New(msg)
			}
			continue
		}
		return pw, nil
	}
}

func validateNewPassword(pw string) error {
	if err := authpolicy.ValidatePassword(pw); err != nil {
		return localizePasswordError(err)
	}
	return nil
}

// localizePasswordError maps every policy error to a user-facing message; an
// unknown future policy error is still rejected instead of being treated as
// acceptance.
func localizePasswordError(err error) error {
	switch {
	case errors.Is(err, authpolicy.ErrTooShort):
		return fmt.Errorf("新密码至少需要 %d 个字符", authpolicy.MinAdminPasswordLength)
	case errors.Is(err, authpolicy.ErrTooLong):
		return fmt.Errorf("新密码不能超过 %d 个字符", authpolicy.MaxAdminPasswordLength)
	default:
		return fmt.Errorf("新密码不符合密码策略: %w", err)
	}
}

func Show(ctx context.Context, dbPath string, out io.Writer) error {
	if out == nil {
		out = io.Discard
	}
	st, absPath, err := openStore(dbPath, false)
	if err != nil {
		return err
	}
	defer st.Close()
	user, err := st.GetFirstUser(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("数据库中还没有管理员，请运行 fugarectl passwd 创建")
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "数据库: %s\n", absPath)
	fmt.Fprintf(out, "管理员用户名: %s\n", user.Username)
	fmt.Fprintf(out, "用户 ID: %s\n", user.ID)
	fmt.Fprintf(out, "创建时间: %s\n", time.UnixMilli(user.CreatedAt).Format("2006-01-02 15:04:05"))
	return nil
}

// CreateTokenOptions configures one enrollment token creation operation.
type CreateTokenOptions struct {
	DBPath      string
	TTL         string
	CreatedBy   string
	AllowCreate bool
	Raw         bool
	Out         io.Writer
	ErrOut      io.Writer
}

// CreateEnrollmentToken creates a one-time enrollment token, writes its audit
// entry, and prints the token to out.
func CreateEnrollmentToken(ctx context.Context, opts CreateTokenOptions) error {
	if opts.Out == nil {
		opts.Out = io.Discard
	}
	if opts.ErrOut == nil {
		opts.ErrOut = io.Discard
	}
	ttl, err := ParseTokenTTL(opts.TTL)
	if err != nil {
		return err
	}
	st, _, err := openStore(opts.DBPath, opts.AllowCreate)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := st.Close(); closeErr != nil {
			fmt.Fprintf(opts.ErrOut, "警告: 关闭数据库失败: %v\n", closeErr)
		}
	}()

	issued, err := application.NewEnrollmentTokenService(st, nil).CreateCLI(ctx, application.CreateEnrollmentTokenCLIInput{
		TTL:       ttl,
		CreatedBy: strings.TrimSpace(opts.CreatedBy),
		Actor:     audit.AuditActorCLI,
	})
	if err != nil {
		return fmt.Errorf("创建注册 token: %w", err)
	}

	if opts.Raw {
		fmt.Fprintln(opts.Out, issued.Token)
		return nil
	}
	expires := "永不过期"
	if issued.ExpiresAt > 0 {
		expires = time.UnixMilli(issued.ExpiresAt).Format(time.RFC3339)
	}
	fmt.Fprintf(opts.Out, "已创建注册 token（有效期至 %s，仅显示一次）:\n%s\n", expires, issued.Token)
	return nil
}
