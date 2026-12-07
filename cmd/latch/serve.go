package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/sachin-acharya-projects/latchkey/internal/api"
	"github.com/sachin-acharya-projects/latchkey/internal/config"
	"github.com/sachin-acharya-projects/latchkey/internal/core"
	lkcrypto "github.com/sachin-acharya-projects/latchkey/internal/crypto"
	"github.com/sachin-acharya-projects/latchkey/internal/events"
	"github.com/sachin-acharya-projects/latchkey/internal/fwdauth"
	"github.com/sachin-acharya-projects/latchkey/internal/httpx"
	"github.com/sachin-acharya-projects/latchkey/internal/oidcop"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
	"github.com/sachin-acharya-projects/latchkey/internal/version"
	"github.com/sachin-acharya-projects/latchkey/internal/web"
)

func newLogger(c config.Log) *slog.Logger {
	var lvl slog.Level
	_ = lvl.UnmarshalText([]byte(c.Level))
	opts := &slog.HandlerOptions{Level: lvl}
	if c.Format == "text" {
		return slog.New(slog.NewTextHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewJSONHandler(os.Stderr, opts))
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfgPath := fs.String("config", os.Getenv("LATCH_CONFIG_FILE"), "TOML config file (optional; env vars override it)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath, nil)
	if err != nil {
		return err
	}
	log := newLogger(cfg.Log)
	slog.SetDefault(log)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	master, err := cfg.Security.MasterKey(nil)
	if err != nil {
		return fmt.Errorf("%w\nhint: point LATCH_SECURITY_MASTER_KEY_FILE at a file holding a random string of 32+ characters (server-configs: secret.master_key in services.conf, created by make secrets). Back it up: encrypted secrets cannot be recovered without it", err)
	}
	secretsKey, err := lkcrypto.Derive(master, lkcrypto.PurposeSecrets)
	if err != nil {
		return err
	}
	box, err := lkcrypto.NewBox(secretsKey)
	if err != nil {
		return err
	}

	dsn, err := cfg.Database.ConnString(nil)
	if err != nil {
		return err
	}
	if cfg.Database.IsFallback() {
		log.Warn("no database configured; using the built-in SQLite database (set LATCH_DATABASE_* for Postgres)",
			"path", strings.TrimPrefix(dsn, "sqlite://"))
	}
	st, err := openWithRetry(ctx, log, dsn)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	if err := st.Migrate(ctx); err != nil {
		return err
	}

	var dec *core.Decider
	disp := events.New(st, log)
	svc := core.New(st, store.DefaultRealm, func(c context.Context) { dec.Reload(c); disp.Notify() })
	if dec, err = core.NewDecider(ctx, st, svc); err != nil {
		return fmt.Errorf("load policies: %w", err)
	}
	dec.OnReloadError = func(err error) { log.Error("policy reload failed; previous policies stay active", "err", err) }
	if err := svc.EnsureBuiltins(ctx); err != nil {
		return fmt.Errorf("built-in admin app: %w", err)
	}
	if n, err := st.Q().CountUsers(ctx, store.DefaultRealm); err == nil && n == 0 {
		log.Warn("no users yet: create the owner with `latch admin create-owner -username <name>` " +
			"(in Docker: docker exec -it latchkey /latch admin create-owner -username <name>)")
	}
	keys, err := core.NewKeys(ctx, st, svc, box, lkcrypto.RotationPolicy{})
	if err != nil {
		return fmt.Errorf("signing keys: %w", err)
	}
	go keys.Run(ctx, func(err error) { log.Error("signing key rotation failed", "err", err) })
	oidcKey, err := lkcrypto.Derive(master, lkcrypto.PurposeOIDC)
	if err != nil {
		return err
	}
	go disp.Run(ctx)
	go watchExternalChanges(ctx, st, dec, log)

	apiSrv, err := api.New(svc, dec, log, cfg.Server.TrustedProxies)
	if err != nil {
		return err
	}
	auth := core.NewAuth(st, svc, box, core.AuthConfig{})
	apiSrv.WithAuth(auth)
	if cfg.Server.ExternalURL == "" {
		return errors.New("server.external_url is not set (LATCH_SERVER_EXTERNAL_URL), e.g. https://auth.example.com — sign-in redirects need it")
	}
	extURL, err := url.Parse(cfg.Server.ExternalURL)
	if err != nil {
		return err
	}
	proxies, err := httpx.NewProxies(cfg.Server.TrustedProxies)
	if err != nil {
		return err
	}
	flowKey, err := lkcrypto.Derive(master, lkcrypto.PurposeFlow)
	if err != nil {
		return err
	}
	pages, err := web.New(web.Config{ExternalURL: extURL, CookieDomain: cfg.Server.CookieDomain}, svc, auth, dec, flowKey, proxies, log)
	if err != nil {
		return err
	}
	passkeys, err := core.NewPasskeys(st, svc, auth, extURL, "Latchkey")
	if err != nil {
		return fmt.Errorf("%w\nhint: passkeys need LATCH_SERVER_EXTERNAL_URL to use a domain name (e.g. https://auth.example.com), not an IP address", err)
	}
	pages.WithPasskeys(passkeys)
	provider, err := oidcop.New(extURL, st, svc, auth, dec, keys, proxies, [32]byte(oidcKey), log)
	if err != nil {
		return fmt.Errorf("oidc: %w", err)
	}
	apiSrv.WithIssuer(provider.Issuer())
	go provider.Run(ctx)
	fwd := fwdauth.New(svc, auth, dec, proxies, extURL, log)

	mux := http.NewServeMux()
	mux.Handle("/api/", apiSrv.Handler())
	mux.Handle("GET /fwd/verify", fwd)
	provider.Register(mux)
	mux.Handle("/", pages.Handler())
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, map[string]string{"status": "ok"}) })
	mux.HandleFunc("GET /ready", func(w http.ResponseWriter, r *http.Request) {
		c, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if _, err := st.MigrationStatuses(c); err != nil {
			writeJSON(w, 503, map[string]string{"status": "unavailable", "reason": "database"})
			return
		}
		writeJSON(w, 200, map[string]string{"status": "ready"})
	})
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]string{"version": version.Version, "commit": version.Commit, "date": version.Date})
	})

	srv := &http.Server{
		Addr:              cfg.Server.HTTPListen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Info("latchkey started", "version", version.Version, "listen", cfg.Server.HTTPListen, "db", st.Dialect(),
		"ldap", cfg.Features.LDAP)

	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		log.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return err
		}
	}
	return nil
}

// openWithRetry waits for the database, which may still be starting when
// the container comes up (compose depends_on covers most, not all, cases).
func openWithRetry(ctx context.Context, log *slog.Logger, dsn string) (*store.Store, error) {
	delay := time.Second
	for attempt := 1; ; attempt++ {
		st, err := store.Open(ctx, dsn)
		if err == nil {
			return st, nil
		}
		if store.IsAuthError(err) {
			return nil, fmt.Errorf("%w\nhint: the database rejected the user or password; check LATCH_DATABASE_USER and the file in LATCH_DATABASE_PASSWORD_FILE (it must match the password the database user was created with)", err)
		}
		if attempt >= 10 {
			return nil, err
		}
		log.Warn("database not reachable yet, retrying", "attempt", attempt, "in", delay.String(), "err", err)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
		delay = min(delay*2, 15*time.Second)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// cmdHealth is the container healthcheck (the image has no shell or curl):
// it exits 0 when /ready answers 200.
func cmdHealth(args []string) error {
	fs := flag.NewFlagSet("health", flag.ContinueOnError)
	cfgPath := fs.String("config", os.Getenv("LATCH_CONFIG_FILE"), "TOML config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	listen := ":9000"
	if cfg, err := config.Load(*cfgPath, nil); err == nil {
		listen = cfg.Server.HTTPListen
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + net.JoinHostPort(host, port) + "/ready")
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("not ready: HTTP %d", resp.StatusCode)
	}
	return nil
}

// watchExternalChanges reloads policies when another process (the CLI, a
// second instance) changed something. It polls the newest audit sequence,
// which every change advances.
func watchExternalChanges(ctx context.Context, st *store.Store, dec *core.Decider, log *slog.Logger) {
	last, _ := st.Q().LatestAuditSeq(ctx)
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			seq, err := st.Q().LatestAuditSeq(ctx)
			if err != nil {
				log.Warn("change watch failed", "err", err)
				continue
			}
			if seq != last {
				last = seq
				dec.Reload(ctx)
			}
		}
	}
}
