package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/jaymart1983/mcp-gateway/internal/domain"
	"github.com/jaymart1983/mcp-gateway/web"
	"github.com/jaymart1983/homelab-ops/platform/pkg/auth"
	"github.com/jaymart1983/homelab-ops/platform/pkg/config"
	"github.com/jaymart1983/homelab-ops/platform/pkg/db"
	"github.com/jaymart1983/homelab-ops/platform/pkg/jobs"
	"github.com/jaymart1983/homelab-ops/platform/pkg/mcp"
	"github.com/jaymart1983/homelab-ops/platform/pkg/server"
	"github.com/jaymart1983/homelab-ops/platform/pkg/sse"
)

func main() {
	healthcheck := flag.Bool("healthcheck", false, "Probe local /healthz and exit 0 if healthy")
	flag.Parse()

	if *healthcheck {
		os.Exit(runHealthcheck())
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx := context.Background()

	cfg, err := config.LoadFromEnv()
	if err != nil {
		logger.Error("invalid configuration", "err", err)
		os.Exit(1)
	}

	var authStore auth.Store
	var mcpStore mcp.Store
	var gwStore domain.Store
	if cfg.DatabaseURL != "" {
		pool, err := db.Open(ctx, cfg.DatabaseURL)
		if err != nil {
			logger.Error("failed to open database", "err", err)
			os.Exit(1)
		}
		defer pool.Close()
		authStore = auth.NewPostgresStore(pool)
		mcpStore = mcp.NewPostgresStore(pool)
		gwStore = domain.NewPostgresStore(pool)
	} else {
		logger.Warn("DATABASE_URL unset; running with ephemeral in-memory stores")
		authStore = auth.NewMemoryStore()
		mcpStore = mcp.NewMemoryStore()
		gwStore = domain.NewMemoryStore()
	}

	authSvc := auth.NewService(cfg, authStore, nil)
	// MCP Gateway serves a combined /.well-known/jwks.json (MCP Gateway + optional SSO Handoff keys).
	authSvc.SetDisableJWKSRoute(true)
	mcpSrv := mcp.NewServer(cfg, mcpStore, authSvc, authStore)

	mux := http.NewServeMux()
	authSvc.RegisterRoutes(mux)
	mcpSrv.RegisterRoutes(mux)

	broker := sse.NewBroker()
	broker.RegisterRoutes(mux, authSvc)

	gwSvc, err := domain.NewService(cfg, gwStore, authStore, authSvc, mcpSrv, broker, logger)
	if err != nil {
		logger.Error("failed to initialize MCP gateway service", "err", err)
		os.Exit(1)
	}
	gwSvc.SetMCPStore(mcpStore)
	gwSvc.RegisterRoutes(mux)

	sched := jobs.NewScheduler(logger)
	sched.SetCronSecret(cfg.JobCronSecret)
	sched.Register(jobs.Job{
		Name:     "sync-upstream-catalogs",
		Interval: 15 * time.Minute,
		Run:      gwSvc.BackgroundSyncJob,
	})
	sched.RegisterRoutes(mux, authSvc)
	if !cfg.DisableInternalJobSchedule {
		sched.Start(ctx)
	}

	if err := server.ListenAndServe(ctx, server.Options{
		Config: cfg,
		Mux:    mux,
		WebFS:  web.StaticFS(),
		Logger: logger,
	}); err != nil {
		logger.Error("server exited with error", "err", err)
		os.Exit(1)
	}
}

func runHealthcheck() int {
	addr := os.Getenv("APP_LISTEN_ADDR")
	if addr == "" {
		if port := os.Getenv("PORT"); port != "" {
			addr = ":" + port
		} else {
			addr = ":8080"
		}
	}
	if addr[0] == ':' {
		addr = "127.0.0.1" + addr
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://%s/healthz", addr))
	if err != nil {
		return 1
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
