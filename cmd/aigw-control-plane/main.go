// Command aigw-control-plane runs the AI Gateway control plane (REST Admin API
// and Envoy v3 SotW ADS management server).
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	_ "github.com/jackc/pgx/v5/stdlib"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"aigw-control-plane/internal/adminapi"
	"aigw-control-plane/internal/auth"
	"aigw-control-plane/internal/ca"
	"aigw-control-plane/internal/chatpage"
	"aigw-control-plane/internal/compiler"
	"aigw-control-plane/internal/config"
	"aigw-control-plane/internal/crd"
	"aigw-control-plane/internal/crypto"
	"aigw-control-plane/internal/domain"
	"aigw-control-plane/internal/gitops"
	"aigw-control-plane/internal/ingest"
	"aigw-control-plane/internal/store"
	"aigw-control-plane/internal/store/memory"
	"aigw-control-plane/internal/store/postgres"
	"aigw-control-plane/internal/validator"
	"aigw-control-plane/internal/xds"
	"aigw-control-plane/web"
	aigwv1 "go-voy/api/aigw/v1"
	cav1 "go-voy/api/ca/v1"
	"go-voy/pkg/controlplane/ledger"
	"go-voy/pkg/controlplane/pricing"
	"go-voy/pkg/controlplane/reconcile"
	"go-voy/pkg/stats"
)

func main() {
	cfgPath := flag.String("c", "", "path to control-plane YAML config")
	healthURL := flag.String("healthcheck", "", "probe HTTP health endpoint and exit")
	flag.Parse()

	if *healthURL != "" {
		os.Exit(runHealthcheck(*healthURL))
	}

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

	keyRing, err := buildMasterKeyRing(cfg)
	if err != nil {
		log.Fatalf("master key init: %v", err)
	}

	cfgStore, changesCh, db, cleanupDB, err := openStore(ctx, cfg)
	if err != nil {
		log.Fatalf("store init: %v", err)
	}
	if cleanupDB != nil {
		defer func() { _ = cleanupDB() }()
	}

	comp := compiler.New(keyRing)
	val := validator.New(cfgStore, validator.Policy{
		BaseURL:             cfg.BaseURLPolicy(),
		MaxFallbackAttempts: cfg.Security.MaxFallbackAttempts,
	})

	requireMTLS := (cfg.GRPCTLS != nil && cfg.GRPCTLS.RequireClientCertificate) || cfg.CA.Enabled
	xdsSrv := xds.NewServer(cfg.InstanceID, requireMTLS, cfgStore, comp)

	ledgerStore, err := openLedgerStore(ctx, cfg, db)
	if err != nil {
		log.Fatalf("ledger store init: %v", err)
	}
	statsReg := stats.NewRegistry()
	ingestSrv := ingest.NewServer(ledgerStore, cfgStore, requireMTLS, statsReg)

	var (
		adsGRPCSrv     *grpc.Server
		usageGRPCSrv   *grpc.Server
		billingGRPCSrv *grpc.Server
		kafkaRunner    *ingest.KafkaRunner
		caGRPCSrv      *grpc.Server
		certProv       *ca.ServerCertProvider
		httpSrv        *http.Server
		gwPodStore     *crd.GatewayPodStore
	)

	if cfg.CA.Enabled {
		caInst, caAuth, err := initControlPlaneCA(ctx, cfg)
		if err != nil {
			log.Fatalf("ca init: %v", err)
		}
		certTTL, err := time.ParseDuration(cfg.CA.CertTTL)
		if err != nil || certTTL <= 0 {
			certTTL = ca.DefaultLeafTTL
		}
		dnsNames := cfg.CA.DNSNames
		if len(dnsNames) == 0 {
			dnsNames = defaultControlPlaneDNSNames(cfg)
		}
		certProv, err = ca.NewServerCertProvider(caInst, dnsNames, certTTL)
		if err != nil {
			log.Fatalf("ca server cert init: %v", err)
		}
		go certProv.RunRotation(ctx)

		allowedSAs := cfg.CA.AllowedServiceAccounts
		if len(allowedSAs) == 0 && cfg.IsKubernetesMode() {
			ns := cfg.Kubernetes.Namespace
			if ns == "" {
				ns = "aigw-system"
			}
			allowedSAs = []string{ns + "/*"}
		}
		trustPolicy := xds.TrustPolicy{
			TrustDomain:            cfg.CA.TrustDomain,
			AllowedServiceAccounts: allowedSAs,
			AllowSameCA:            true,
		}
		xdsSrv.SetTrustPolicy(trustPolicy)
		ingestSrv.SetTrustPolicy(trustPolicy)

		caLn, err := net.Listen("tcp", cfg.CA.Address)
		if err != nil {
			log.Fatalf("listen ca %s: %v", cfg.CA.Address, err)
		}
		caGRPCSrv = grpc.NewServer(grpc.Creds(credentials.NewTLS(certProv.TLSConfig(false))))
		cav1.RegisterCertificateAuthorityServer(caGRPCSrv, ca.NewServer(caInst, caAuth))
		go func() {
			if err := caGRPCSrv.Serve(caLn); err != nil {
				log.Printf("ca server stopped: %v", err)
			}
		}()
	}

	if cfg.IsKubernetesMode() {
		rec := crd.NewReconciler(cfgStore, val, keyRing)
		ctrl, err := crd.NewInClusterController(rec, cfg.Kubernetes.Namespace, cfg.Kubernetes.GatewayLabelSelector)
		if err != nil {
			log.Fatalf("k8s controller init: %v", err)
		}
		ctrl.EnableLeaderElection(cfg.InstanceID, "aigw-control-plane-leader")
		gwPodStore = ctrl.GatewayPods()
		go ctrl.Run(ctx, cfg.KubernetesPollDuration())
	}

	if cfg.HasComponent("ads") {
		grpcOpts, err := buildGRPCServerOptions(cfg, certProv)
		if err != nil {
			log.Fatalf("grpc tls: %v", err)
		}
		adsLn, err := net.Listen("tcp", cfg.Server.ADSAddress)
		if err != nil {
			log.Fatalf("listen ads %s: %v", cfg.Server.ADSAddress, err)
		}
		adsGRPCSrv = grpc.NewServer(grpcOpts...)
		discoveryv3.RegisterAggregatedDiscoveryServiceServer(adsGRPCSrv, xdsSrv)

		go xdsSrv.RunSyncLoop(ctx, changesCh, cfg.CompileDebounceDuration(), cfg.ReconcilePollDuration())
		go func() {
			if err := adsGRPCSrv.Serve(adsLn); err != nil {
				log.Printf("ads server stopped: %v", err)
			}
		}()
	}

	if cfg.HasComponent("ingest") {
		if cfg.IngestGRPCEnabled() {
			grpcOpts, err := buildGRPCServerOptions(cfg, certProv)
			if err != nil {
				log.Fatalf("ingest grpc tls: %v", err)
			}
			usageLn, err := net.Listen("tcp", cfg.Server.UsageAddress)
			if err != nil {
				log.Fatalf("listen usage %s: %v", cfg.Server.UsageAddress, err)
			}
			billingLn, err := net.Listen("tcp", cfg.Server.BillingAddress)
			if err != nil {
				log.Fatalf("listen billing %s: %v", cfg.Server.BillingAddress, err)
			}
			usageGRPCSrv = grpc.NewServer(grpcOpts...)
			aigwv1.RegisterUsageIngestServer(usageGRPCSrv, ingestSrv)
			billingGRPCSrv = grpc.NewServer(grpcOpts...)
			aigwv1.RegisterBillingIngestServer(billingGRPCSrv, ingestSrv)

			go func() {
				if err := usageGRPCSrv.Serve(usageLn); err != nil {
					log.Printf("usage ingest server stopped: %v", err)
				}
			}()
			go func() {
				if err := billingGRPCSrv.Serve(billingLn); err != nil {
					log.Printf("billing ingest server stopped: %v", err)
				}
			}()
		}
		if cfg.Ingest.Kafka.Enabled {
			var err error
			kafkaRunner, err = ingest.NewKafkaRunner(ctx, cfg.Ingest.Kafka, ledgerStore, cfgStore, statsReg)
			if err != nil {
				log.Fatalf("ingest kafka init: %v", err)
			}
			kafkaRunner.Start(ctx)
		}
		go reconcile.NewSweeper(ledgerStore, statsReg).Run(ctx, cfg.SweepDuration())
	}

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

	if cfg.HasComponent("api") {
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
		var oidcProv auth.OIDCProvider
		if cfg.Auth.OIDC != nil && cfg.Auth.OIDC.IssuerURL != "" {
			var clientSecret string
			if cfg.Auth.OIDC.ClientSecretEnv != "" {
				clientSecret = os.Getenv(cfg.Auth.OIDC.ClientSecretEnv)
			}
			p, err := auth.NewGenericOIDCProvider(auth.OIDCConfig{
				IssuerURL:    cfg.Auth.OIDC.IssuerURL,
				ClientID:     cfg.Auth.OIDC.ClientID,
				ClientSecret: clientSecret,
				RedirectURL:  cfg.Auth.OIDC.RedirectURL,
				Scopes:       cfg.Auth.OIDC.Scopes,
			})
			if err != nil {
				log.Fatalf("oidc init: %v", err)
			}
			oidcProv = p
		}
		seedBootstrapAdmin(ctx, cfgStore)
		chatHandler := chatpage.New(chatpage.Options{
			DataPlaneURL: cfg.Server.DataPlaneURL,
			ChatDemoZip:  cfg.Server.ChatDemoZip,
			TeamResolver: func(ctx context.Context, keyID string) (string, bool) {
				vk, err := cfgStore.GetVirtualKey(ctx, keyID)
				if err != nil || vk == nil || strings.TrimSpace(vk.TeamID) == "" {
					return "", false
				}
				return strings.TrimSpace(vk.TeamID), true
			},
		})
		var kafkaHealthy func() bool
		if kafkaRunner != nil {
			kafkaHealthy = kafkaRunner.Healthy
		}
		apiSrv := adminapi.NewServer(adminapi.Options{
			Store:             cfgStore,
			Ledger:            ledgerStore,
			Pricing:           pricingEngine,
			Stats:             statsReg,
			Validator:         val,
			Keys:              keyRing,
			XDS:               xdsSrv,
			JWT:               jwtMgr,
			OIDC:              oidcProv,
			GitOps:            gitops.NewEngine(cfgStore, val),
			UIHandler:         web.Handler(),
			ChatHandler:       chatHandler,
			DB:                db,
			KafkaHealthCheck:  kafkaHealthy,
			AdminToken:        adminToken,
			AllowInsecureDev:  cfg.Auth.AllowInsecureDev,
			AllowRegistration: cfg.Auth.AllowRegistration,
			K8sMode:            cfg.IsKubernetesMode(),
			GatewayPods:        gwPodStore,
			DataPlaneURL:       cfg.Server.DataPlaneURL,
			PublicDataPlaneURL: cfg.Server.PublicDataPlaneURL,
		})
		httpLn, err := net.Listen("tcp", cfg.Server.HTTPAddress)
		if err != nil {
			log.Fatalf("listen http %s: %v", cfg.Server.HTTPAddress, err)
		}
		httpSrv = &http.Server{
			Addr:              cfg.Server.HTTPAddress,
			Handler:           apiSrv.Handler(),
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			if err := httpSrv.Serve(httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("http server stopped: %v", err)
			}
		}()
	}

	mode := "in-memory (NON-PERSISTENT)"
	if db != nil {
		mode = "postgres"
	}
	log.Printf("aigw-control-plane started: instance=%s mode=%s k8s_mode=%v components=%v ads=%s ingest_grpc=%v usage=%s billing=%s ingest_kafka=%v kafka_brokers=%v http=%s chat=/deepseek-chat/ dataplane=%s",
		cfg.InstanceID, mode, cfg.IsKubernetesMode(), cfg.Components, cfg.Server.ADSAddress, cfg.IngestGRPCEnabled(), cfg.Server.UsageAddress, cfg.Server.BillingAddress, cfg.Ingest.Kafka.Enabled, cfg.Ingest.Kafka.Brokers, cfg.Server.HTTPAddress, cfg.Server.DataPlaneURL)

	<-ctx.Done()
	if httpSrv != nil {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = httpSrv.Shutdown(shutCtx)
		cancel()
	}
	if kafkaRunner != nil {
		kafkaRunner.Close()
	}
	if usageGRPCSrv != nil {
		usageGRPCSrv.GracefulStop()
	}
	if billingGRPCSrv != nil {
		billingGRPCSrv.GracefulStop()
	}
	if adsGRPCSrv != nil {
		adsGRPCSrv.GracefulStop()
	}
	if caGRPCSrv != nil {
		caGRPCSrv.GracefulStop()
	}
}

func initControlPlaneCA(ctx context.Context, cfg *config.Config) (*ca.CA, ca.Authenticator, error) {
	opts := ca.Options{
		TrustDomain: cfg.CA.TrustDomain,
		DataDir:     cfg.CA.DataDir,
	}
	var auth ca.Authenticator
	if cfg.IsKubernetesMode() {
		host := os.Getenv("KUBERNETES_SERVICE_HOST")
		port := os.Getenv("KUBERNETES_SERVICE_PORT")
		const saTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
		tokBytes, err := os.ReadFile(saTokenFile)
		if err != nil {
			return nil, nil, fmt.Errorf("read serviceaccount token: %w", err)
		}
		caBytes, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
		if err != nil {
			return nil, nil, fmt.Errorf("read serviceaccount ca: %w", err)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(caBytes)
		k8sCfg := &ca.K8sSyncConfig{
			APIServerURL:    "https://" + host + ":" + port,
			BearerToken:     strings.TrimSpace(string(tokBytes)),
			BearerTokenFile: saTokenFile,
			Namespace:       cfg.Kubernetes.Namespace,
			HTTPClient: &http.Client{
				Timeout:   10 * time.Second,
				Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}},
			},
		}
		opts.K8s = k8sCfg
		auth = &ca.TokenReviewAuthenticator{
			K8s:         k8sCfg,
			TrustDomain: cfg.CA.TrustDomain,
			Audience:    "aigw-ca",
		}
	} else {
		auth = &ca.JoinTokenAuthenticator{
			ExpectedToken: os.Getenv(cfg.CA.JoinTokenEnv),
			TrustDomain:   cfg.CA.TrustDomain,
		}
	}
	caInst, err := ca.NewOrLoad(ctx, opts)
	if err != nil {
		return nil, nil, err
	}
	return caInst, auth, nil
}

func defaultControlPlaneDNSNames(cfg *config.Config) []string {
	ns := cfg.Kubernetes.Namespace
	if ns == "" {
		ns = "aigw-system"
	}
	return []string{
		"localhost",
		"control-plane",
		"aigw-control-plane",
		"aigw-control-plane." + ns + ".svc",
		"aigw-control-plane." + ns + ".svc.cluster.local",
		"aigw-aigw-control-plane." + ns + ".svc",
		"aigw-aigw-control-plane." + ns + ".svc.cluster.local",
	}
}

func buildMasterKeyRing(cfg *config.Config) (*crypto.MasterKeyRing, error) {
	if len(cfg.Crypto.MasterKeys) == 0 {
		if envKey := os.Getenv("AIGW_MASTER_KEY"); envKey != "" {
			k, err := crypto.ParseKeyMaterial(envKey)
			if err != nil {
				return nil, fmt.Errorf("AIGW_MASTER_KEY: %w", err)
			}
			return crypto.NewMasterKeyRing(cfg.Crypto.ActiveKeyID, map[string][]byte{cfg.Crypto.ActiveKeyID: k})
		}
		if cfg.Auth.AllowInsecureDev || !cfg.Storage.Postgres.Require {
			log.Printf("WARNING: no master_keys configured; generating ephemeral in-memory AES-256 key (DEV ONLY)")
			return crypto.NewEphemeralKeyRing()
		}
		return nil, errors.New("crypto.master_keys or AIGW_MASTER_KEY is required in production")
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

func openStore(ctx context.Context, cfg *config.Config) (store.ConfigStore, <-chan int64, *sql.DB, func() error, error) {
	dsn := os.Getenv(cfg.Storage.Postgres.DSNEnv)
	if dsn == "" {
		if cfg.Storage.Postgres.Require {
			return nil, nil, nil, nil, fmt.Errorf("storage.postgres.require is true, but %s is empty", cfg.Storage.Postgres.DSNEnv)
		}
		log.Printf("WARNING: %s is empty; running with IN-MEMORY config store (NON-PERSISTENT)", cfg.Storage.Postgres.DSNEnv)
		ms := memory.New()
		ch, _ := ms.SubscribeChanges()
		return ms, ch, nil, nil, nil
	}

	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("open postgres driver: %w", err)
	}
	db.SetMaxOpenConns(cfg.Storage.Postgres.MaxOpenConns)
	db.SetMaxIdleConns(cfg.Storage.Postgres.MaxIdleConns)
	if life, err := time.ParseDuration(cfg.Storage.Postgres.ConnMaxLifetime); err == nil && life > 0 {
		db.SetConnMaxLifetime(life)
	}

	pingTimeout := 5 * time.Second
	if pt, err := time.ParseDuration(cfg.Storage.Postgres.PingTimeout); err == nil && pt > 0 {
		pingTimeout = pt
	}
	pingCtx, cancel := context.WithTimeout(ctx, pingTimeout)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		_ = db.Close()
		return nil, nil, nil, nil, fmt.Errorf("ping postgres: %w", err)
	}

	pgStore := postgres.New(db, dsn)
	if cfg.PostgresAutoMigrate() {
		migCtx, mCancel := context.WithTimeout(ctx, 15*time.Second)
		defer mCancel()
		if err := pgStore.InitSchema(migCtx); err != nil {
			_ = db.Close()
			return nil, nil, nil, nil, fmt.Errorf("init postgres schema: %w", err)
		}
	}

	ch, err := pgStore.ListenChanges(ctx)
	if err != nil {
		_ = db.Close()
		return nil, nil, nil, nil, fmt.Errorf("listen postgres changes: %w", err)
	}
	return pgStore, ch, db, db.Close, nil
}

func openLedgerStore(ctx context.Context, cfg *config.Config, db *sql.DB) (ledger.LedgerStore, error) {
	if db == nil {
		return ledger.NewMemoryStore(), nil
	}
	pgLedger := ledger.NewPostgresStore(db)
	if cfg.PostgresAutoMigrate() {
		migCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		if err := pgLedger.InitSchema(migCtx); err != nil {
			return nil, fmt.Errorf("init ledger schema: %w", err)
		}
	}
	return pgLedger, nil
}

func buildGRPCServerOptions(cfg *config.Config, certProv *ca.ServerCertProvider) ([]grpc.ServerOption, error) {
	if certProv != nil {
		return []grpc.ServerOption{grpc.Creds(credentials.NewTLS(certProv.TLSConfig(true)))}, nil
	}
	if cfg.GRPCTLS != nil {
		creds, err := loadServerCreds(cfg.GRPCTLS.CAFile, cfg.GRPCTLS.CertFile, cfg.GRPCTLS.KeyFile, cfg.GRPCTLS.RequireClientCertificate)
		if err != nil {
			return nil, err
		}
		return []grpc.ServerOption{grpc.Creds(creds)}, nil
	}
	return nil, nil
}

func loadServerCreds(caFile, certFile, keyFile string, requireClient bool) (credentials.TransportCredentials, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	if caFile != "" {
		caBytes, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(caBytes)
		tlsCfg.ClientCAs = pool
		if requireClient {
			tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
		}
	}
	return credentials.NewTLS(tlsCfg), nil
}

func seedBootstrapAdmin(ctx context.Context, st store.ConfigStore) {
	pass := os.Getenv("AIGW_ADMIN_PASSWORD")
	if pass == "" {
		return
	}
	email := os.Getenv("AIGW_ADMIN_EMAIL")
	if email == "" {
		email = "admin@aigw.local"
	}
	hash, err := auth.HashPassword(pass)
	if err != nil {
		log.Printf("WARNING: bootstrap admin password invalid: %v", err)
		return
	}
	_, _ = st.UpsertUser(ctx, domain.CPUser{
		UserID:          "usr_admin",
		Username:        "admin",
		Email:           email,
		PasswordHash:    hash,
		IsPlatformAdmin: true,
		Status:          "ACTIVE",
	})
}

func runHealthcheck(targetURL string) int {
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(targetURL)
	if err != nil {
		return 1
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return 0
	}
	return 1
}
