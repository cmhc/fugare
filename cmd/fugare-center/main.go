// Command fugare-center runs the fugare center HTTP server.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/fugare/fugare/internal/api"
	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/captcha"
	"github.com/fugare/fugare/internal/hub"
	"github.com/fugare/fugare/internal/outbox"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
	"github.com/fugare/fugare/internal/update"
	"github.com/fugare/fugare/internal/version"
)

func main() {
	stdout := io.Writer(os.Stdout)
	listenDefault := os.Getenv("FUGARE_LISTEN")
	if listenDefault == "" {
		listenDefault = ":8080"
	}
	dbDefault := os.Getenv("FUGARE_DB_PATH")
	if dbDefault == "" {
		dbDefault = "fugare-center.db"
	}
	updateConfigDefault := os.Getenv("FUGARE_UPDATE_CONFIG")
	if updateConfigDefault == "" {
		updateConfigDefault = update.DefaultConfigPath
	}

	listen := flag.String("listen", listenDefault, "HTTP listen address (env FUGARE_LISTEN)")
	dbPath := flag.String("db", dbDefault, "SQLite database path (env FUGARE_DB_PATH)")
	updateConfig := flag.String("update-config", updateConfigDefault, "update JSON config path (env FUGARE_UPDATE_CONFIG)")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Fprintln(stdout, version.String())
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	opts := options{
		listen:       *listen,
		dbPath:       *dbPath,
		updateConfig: *updateConfig,
		stdout:       os.Stdout,
	}
	if err := run(ctx, opts); err != nil {
		fmt.Fprintln(os.Stderr, "fugare-center:", err)
		os.Exit(1)
	}
}

type options struct {
	listen              string
	dbPath              string
	updateConfig        string
	stdout              io.Writer
	staticFS            fs.FS
	captcha             *captcha.Manager
	hubCfg              hub.Config
	now                 func() int64
	maintenanceInterval time.Duration
}

// app is the fully assembled fugare-center application: the SQLite store, the
// Agent Hub, the AI workflow, and the HTTP API server with every route
// registered on its mux.
type app struct {
	opts              options
	store             *store.Store
	hub               *hub.Hub
	server            *api.Server
	handler           http.Handler
	maintenanceCancel context.CancelFunc
	maintenanceDone   chan struct{}
	outboxDone        chan struct{}
}

// newApp assembles the real center application. It is shared by run and tests
// so route wiring and dependency construction are exercised end to end.
func newApp(ctx context.Context, opts options) (*app, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.stdout == nil {
		opts.stdout = io.Discard
	}
	if opts.listen == "" {
		opts.listen = ":8080"
	}
	if opts.dbPath == "" {
		opts.dbPath = "fugare-center.db"
	}

	st, err := store.Open(opts.dbPath)
	if err != nil {
		return nil, fmt.Errorf("open store: %w", err)
	}
	cancel := true
	defer func() {
		if cancel {
			_ = st.Close()
		}
	}()

	if _, err := application.NewAdminBootstrapService(st, nil).BootstrapAdminFromEnv(ctx, opts.stdout); err != nil {
		return nil, fmt.Errorf("bootstrap admin: %w", err)
	}
	if _, err := application.NewDefaultRuleService(st, nil).Seed(ctx, application.DefaultRulesActor); err != nil {
		return nil, fmt.Errorf("seed default rules: %w", err)
	}

	coordinator := application.NewSyncCoordinator()
	decisions := application.NewDecisionService(st, opts.hubCfg.Clock, opts.hubCfg.Logger, coordinator)
	serverSync := application.NewServerSyncService(st, opts.hubCfg.Logger)
	lifecycle := application.NewServerLifecycleService(st, opts.hubCfg.Logger)
	h, err := hub.New(opts.hubCfg, hub.Dependencies{
		Enrollment:  application.NewEnrollmentService(st, opts.hubCfg.Logger),
		Lifecycle:   lifecycle,
		Sync:        serverSync,
		Decisions:   decisions,
		Coordinator: coordinator,
	})
	if err != nil {
		return nil, fmt.Errorf("init hub: %w", err)
	}
	decisionCommands := application.NewDecisionCommandService(decisions, h, coordinator)
	policyPublisher := application.NewPolicyPublishService(decisions, serverSync, h, coordinator, opts.hubCfg.Clock, opts.hubCfg.Logger)
	logSourcePublisher := application.NewLogSourcePublishService(lifecycle, h, coordinator, opts.hubCfg.Clock, opts.hubCfg.Logger)

	dryrunService := application.NewDryrunService(h)
	agentUpdateService := application.NewAgentUpdateService(lifecycle, h, application.NewAuditService(st, opts.hubCfg.Logger), opts.hubCfg.Logger)
	aiBackend := application.NewAIBackend(st, application.AIBackendOptions{Dryrun: dryrunService})
	aiService := application.NewAIService(
		application.NewAIChatService(st, application.AIChatServiceOptions{Backend: aiBackend}),
		application.NewAIDraftService(st, application.AIDraftServiceOptions{Dryrun: aiBackend}),
		application.NewAIReviewService(st, application.AIReviewServiceOptions{Publisher: policyPublisher}),
	)

	updateConfigPath := opts.updateConfig
	if updateConfigPath == "" {
		updateConfigPath = os.Getenv("FUGARE_UPDATE_CONFIG")
	}
	if updateConfigPath == "" {
		updateConfigPath = update.DefaultConfigPath
	}
	updates := update.NewManager(update.ManagerOptions{ConfigPath: updateConfigPath})
	updateService := application.NewUpdateService(updates, application.NewAuditService(st, opts.hubCfg.Logger), opts.hubCfg.Logger)
	ruleService := application.NewRuleService(st, policyPublisher, nil)
	logSourceService := application.NewLogSourceService(st, logSourcePublisher, nil)
	settingsPublisher := application.PolicyPublisherFunc(func(ctx context.Context) error {
		return policyPublisher.PublishPolicy(ctx)
	})

	server, err := api.New(api.Services{
		Queries:          application.NewQueryService(st),
		Auth:             application.NewAuthService(st, nil),
		Admin:            application.NewAdminService(st, nil),
		EnrollmentTokens: application.NewEnrollmentTokenService(st, nil),
		Settings:         application.NewSettingsService(st, settingsPublisher, nil),
	}, api.Config{
		StaticFS: opts.staticFS,
		Captcha:  opts.captcha,
	})
	if err != nil {
		return nil, fmt.Errorf("init api: %w", err)
	}
	server.RegisterCoreAPI()
	server.RegisterAgentAPI(h)
	server.RegisterRulesAPI(ruleService)
	server.RegisterDecisionsAPI(decisionCommands)
	server.RegisterEventsAPI()
	server.RegisterLogSourcesAPI(logSourceService)
	server.RegisterServerOperationsAPI(agentUpdateService)
	server.RegisterAIAPI(aiService)
	server.RegisterUpdateAPI(updateService)

	// Background housekeeping: apply retention, expire elapsed decisions, and
	// remove expired sessions. Run once before serving, then on a schedule until
	// the app context is cancelled or Close is called.
	nowFn := opts.now
	if nowFn == nil {
		nowFn = protocol.NowMS
	}
	maintCtx, maintCancel := context.WithCancel(ctx)
	if _, err := application.RunMaintenanceOnce(maintCtx, st, decisions, nowFn()); err != nil && maintCtx.Err() == nil {
		log.Printf("fugare-center: maintenance: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		application.RunMaintenanceLoop(maintCtx, st, decisions, opts.maintenanceInterval, nowFn, func(err error) {
			log.Printf("fugare-center: maintenance: %v", err)
		})
	}()
	outboxDone := make(chan struct{})
	go func() {
		defer close(outboxDone)
		outbox.NewDispatcher(st, policyPublisher, logSourcePublisher, nil).Run(maintCtx)
	}()

	cancel = false
	return &app{
		opts:              opts,
		store:             st,
		hub:               h,
		server:            server,
		handler:           server.Handler(),
		maintenanceCancel: maintCancel,
		maintenanceDone:   done,
		outboxDone:        outboxDone,
	}, nil
}

func (a *app) Handler() http.Handler {
	if a == nil {
		return nil
	}
	return a.handler
}

// Close stops the background maintenance loop and releases resources owned by
// the application.
func (a *app) Close() error {
	if a == nil {
		return nil
	}
	if a.maintenanceCancel != nil {
		a.maintenanceCancel()
	}
	if a.maintenanceDone != nil {
		<-a.maintenanceDone
	}
	if a.outboxDone != nil {
		<-a.outboxDone
	}
	if a.hub != nil {
		_ = a.hub.Close()
	}
	if a.store == nil {
		return nil
	}
	return a.store.Close()
}

// run assembles the application, serves it on opts.listen, and shuts down
// gracefully when ctx is cancelled.
func run(ctx context.Context, opts options) error {
	a, err := newApp(ctx, opts)
	if err != nil {
		return err
	}
	defer func() {
		if err := a.Close(); err != nil {
			log.Printf("fugare-center: close store: %v", err)
		}
	}()

	ln, err := net.Listen("tcp", a.opts.listen)
	if err != nil {
		return fmt.Errorf("listen %s: %w", a.opts.listen, err)
	}

	httpSrv := &http.Server{
		Handler:           a.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- httpSrv.Serve(ln)
	}()
	log.Printf("fugare-center %s listening on %s (db %s)", version.String(), ln.Addr(), a.opts.dbPath)

	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve: %w", err)
		}
		return nil
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			_ = httpSrv.Close()
			return fmt.Errorf("shutdown: %w", err)
		}
		if err := <-serveErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve: %w", err)
		}
		return nil
	}
}
