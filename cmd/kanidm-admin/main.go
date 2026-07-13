package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Lochnair/kanidm-admin/v2/internal/audit"
	"github.com/Lochnair/kanidm-admin/v2/internal/config"
	"github.com/Lochnair/kanidm-admin/v2/internal/httpapp"
	"github.com/Lochnair/kanidm-admin/v2/internal/kanidm"
	"github.com/Lochnair/kanidm-admin/v2/internal/logsafe"
	"github.com/Lochnair/kanidm-admin/v2/internal/session"
)

var version = "dev"

func main() {
	if len(os.Args) == 2 && os.Args[1] == "healthcheck" {
		if err := healthcheck(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	cfg, err := config.Load(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "configuration error:", err)
		os.Exit(2)
	}
	var level slog.Level
	switch cfg.LogLevel {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level, ReplaceAttr: logsafe.ReplaceAttr}))
	logger.Info("starting kanidm-admin", "version", version, "listen", cfg.Listen, "external_url", cfg.ExternalURL, "kanidm_url", cfg.KanidmURL, "allowed_principals", cfg.AllowedPrincipals, "allowed_groups", cfg.AllowedGroups, "session_idle_timeout", cfg.SessionIdleTimeout, "session_absolute_timeout", cfg.SessionAbsoluteTimeout, "audit_log", cfg.AuditLog, "audit_disabled", cfg.AuditDisabled, "assisted_credential_updates", cfg.EnableAssistedCredentialUpdates, "trusted_proxy_cidrs", cfg.TrustedProxyCIDRs, "custom_ca", cfg.CAFile != "", "direct_tls", cfg.TLSCert != "", "insecure_http", cfg.InsecureHTTP, "insecure_skip_verify", cfg.InsecureSkipVerify)
	if cfg.InsecureHTTP || cfg.InsecureSkipVerify {
		logger.Warn("unsafe development override enabled", "insecure_http", cfg.InsecureHTTP, "insecure_skip_verify", cfg.InsecureSkipVerify)
	}
	client, err := kanidm.New(cfg.KanidmURL, cfg.CAFile, cfg.InsecureSkipVerify)
	if err != nil {
		logger.Error("Kanidm client initialization failed", "error", err)
		os.Exit(2)
	}
	store := session.New(cfg.SessionIdleTimeout, cfg.SessionAbsoluteTimeout, cfg.PreAuthTimeout)
	stopCleanup := make(chan struct{})
	go store.RunCleanup(stopCleanup)
	app, err := httpapp.New(cfg, client, store, audit.New(cfg.AuditLog, cfg.AuditDisabled), logger, version)
	if err != nil {
		logger.Error("application initialization failed", "error", err)
		os.Exit(2)
	}
	go app.RunCredentialCleanup(stopCleanup)
	server := &http.Server{Addr: cfg.Listen, Handler: app.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 1 << 20}
	errCh := make(chan error, 1)
	go func() {
		if cfg.TLSCert != "" {
			errCh <- server.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
		} else {
			errCh <- server.ListenAndServe()
		}
	}()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	select {
	case sig := <-signals:
		logger.Info("shutdown requested", "signal", sig.String())
	case err := <-errCh:
		if err != nil && err != http.ErrServerClosed {
			logger.Error("HTTP server stopped", "error", err)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			app.CloseCredentialFlows(ctx)
			cancel()
			close(stopCleanup)
			os.Exit(1)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		logger.Error("graceful shutdown failed", "error", err)
	}
	app.CloseCredentialFlows(ctx)
	close(stopCleanup)
	logger.Info("kanidm-admin stopped")
}

func healthcheck() error {
	if configured := os.Getenv("KANIDM_ADMIN_HEALTHCHECK_URL"); configured != "" {
		return checkURL(configured)
	}
	listen := os.Getenv("KANIDM_ADMIN_LISTEN")
	if listen == "" {
		listen = "127.0.0.1:8080"
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	scheme := "http"
	if os.Getenv("KANIDM_ADMIN_TLS_CERT") != "" {
		scheme = "https"
	}
	return checkURL(scheme + "://" + net.JoinHostPort(strings.Trim(host, "[]"), port) + "/healthz")
}

func checkURL(target string) error {
	client := &http.Client{Timeout: 4 * time.Second}
	resp, err := client.Get(target)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health check returned %s", resp.Status)
	}
	return nil
}
