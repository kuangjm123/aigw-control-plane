// Command aigw-console runs the standalone Web UI & Admin API console process,
// decoupled from the xDS/CA/Ingest data-plane control plane.
package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"go-voy/pkg/controlplane/ledger"
	"go-voy/pkg/controlplane/pricing"

	"aigw-control-plane/internal/adminapi"
	"aigw-control-plane/internal/auth"
	"aigw-control-plane/internal/config"
	"aigw-control-plane/internal/console"
	"aigw-control-plane/internal/crypto"
	"aigw-control-plane/internal/gitops"
	"aigw-control-plane/internal/store"
	"aigw-control-plane/internal/store/memory"
	"aigw-control-plane/internal/store/postgres"
	"aigw-control-plane/internal/validator"
	"aigw-control-plane/web"
)

func main() {
	cfgPath := flag.String("c", "", "path to control-plane YAML config")
	listenAddr := flag.String("listen", "0.0.0.0:18081", "HTTP listen address for aigw-console")
	exportDir := flag.String("export-dir", os.Getenv("AIGW_CONSOLE_EXPORT_DIR"), "optional directory to export declarative YAML snapshots")
	flag.Parse()

	cfg := &config.Config{}
	if *cfgPath != "" {
		var err error
		cfg, err = config.Load(*cfgPath)
		if err != nil {
			log.Fatalf("load config: %v", err)
		}
	} else {
		cfg.ApplyDefaults()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	keyRing, err := buildConsoleMasterKeyRing(cfg)
	if err != nil {
		log.Fatalf("key ring init: %v", err)
	}

	var (
		cfgStore    store.ConfigStore
		ledgerStore ledger.LedgerStore
		changesCh   <-chan int64
		db          *sql.DB
	)
	if dsn := os.Getenv(cfg.Storage.Postgres.DSNEnv); dsn != "" {
		db, err = sql.Open("pgx", dsn)
		if err != nil {
			log.Fatalf("open postgres: %v", err)
		}
		defer db.Close()
		pgStore := postgres.New(db, dsn)
		if cfg.PostgresAutoMigrate() {
			if err := pgStore.InitSchema(ctx); err != nil {
				log.Fatalf("init schema: %v", err)
			}
		}
		cfgStore = pgStore
		pgLedger := ledger.NewPostgresStore(db)
		if cfg.PostgresAutoMigrate() {
			_ = pgLedger.InitSchema(ctx)
		}
		ledgerStore = pgLedger
		changesCh, _ = pgStore.ListenChanges(ctx)
	} else {
		ms := memory.New()
		cfgStore = ms
		ledgerStore = ledger.NewMemoryStore()
		changesCh, _ = ms.SubscribeChanges()
	}

	if *exportDir != "" {
		go console.RunFileSyncLoop(ctx, cfgStore, *exportDir, changesCh)
	}

	val := validator.New(cfgStore, validator.Policy{
		BaseURL:             cfg.BaseURLPolicy(),
		MaxFallbackAttempts: cfg.Security.MaxFallbackAttempts,
	})
	adminToken := os.Getenv(cfg.Auth.AdminTokenEnv)
	jwtEnv := cfg.Auth.JWTSecretEnv
	if jwtEnv == "" {
		jwtEnv = "AIGW_JWT_SECRET"
	}
	jwtSecret := os.Getenv(jwtEnv)
	if jwtSecret == "" {
		jwtSecret = adminToken
	}
	jwtMgr := auth.NewJWTManager([]byte(jwtSecret), 15*time.Minute)

	pricingCatalog := pricing.NewCatalog(pricing.CatalogOptions{
		CatalogURL: cfg.Pricing.CatalogURL,
		CacheDir:   cfg.Pricing.CacheDir,
		StaleTTL:   cfg.PricingSyncDuration(),
	})
	pricingEngine := pricing.NewEngine(pricingCatalog)
	if aware, ok := ledgerStore.(ledger.PricingEngineAware); ok {
		aware.SetPricingEngine(pricingEngine)
	}
	if cfg.PricingAutoSyncEnabled() {
		pricingCatalog.StartAutoSync(ctx, cfg.PricingSyncDuration(), cfg.PricingSyncOnStartEnabled())
	}

	apiSrv := adminapi.NewServer(adminapi.Options{
		Store:             cfgStore,
		Ledger:            ledgerStore,
		Pricing:           pricingEngine,
		Validator:         val,
		Keys:              keyRing,
		JWT:               jwtMgr,
		GitOps:            gitops.NewEngine(cfgStore, val),
		UIHandler:         web.Handler(),
		DB:                db,
		AdminToken:        adminToken,
		AllowInsecureDev:  cfg.Auth.AllowInsecureDev,
		AllowRegistration: cfg.Auth.AllowRegistration,
		K8sMode:           cfg.IsKubernetesMode(),
	})

	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Fatalf("listen %s: %v", *listenAddr, err)
	}
	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           apiSrv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("aigw-console stopped: %v", err)
		}
	}()
	log.Printf("aigw-console started: listen=%s export_dir=%q", *listenAddr, *exportDir)

	<-ctx.Done()
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = srv.Shutdown(shutCtx)
	cancel()
}

func buildConsoleMasterKeyRing(cfg *config.Config) (*crypto.MasterKeyRing, error) {
	if len(cfg.Crypto.MasterKeys) == 0 {
		if envKey := os.Getenv("AIGW_MASTER_KEY"); envKey != "" {
			k, err := crypto.ParseKeyMaterial(envKey)
			if err != nil {
				return nil, fmt.Errorf("AIGW_MASTER_KEY: %w", err)
			}
			return crypto.NewMasterKeyRing(cfg.Crypto.ActiveKeyID, map[string][]byte{cfg.Crypto.ActiveKeyID: k})
		}
		if cfg.Auth.AllowInsecureDev || !cfg.Storage.Postgres.Require {
			log.Printf("WARNING: aigw-console has no master_keys/AIGW_MASTER_KEY; generating ephemeral AES-256 key (DEV ONLY)")
			return crypto.NewEphemeralKeyRing()
		}
		return nil, errors.New("crypto.master_keys or AIGW_MASTER_KEY is required")
	}
	keys := make(map[string][]byte, len(cfg.Crypto.MasterKeys))
	for id, ref := range cfg.Crypto.MasterKeys {
		var (
			k   []byte
			err error
		)
		switch {
		case ref.File != "":
			k, err = crypto.LoadKeyFromFile(ref.File)
		case ref.Env != "":
			raw := os.Getenv(ref.Env)
			if raw == "" {
				return nil, fmt.Errorf("master key %q env %q is empty", id, ref.Env)
			}
			k, err = crypto.ParseKeyMaterial(raw)
		default:
			return nil, fmt.Errorf("master key %q must specify file or env", id)
		}
		if err != nil {
			return nil, fmt.Errorf("master key %q: %w", id, err)
		}
		keys[id] = k
	}
	return crypto.NewMasterKeyRing(cfg.Crypto.ActiveKeyID, keys)
}
