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
	"syscall"
	"time"

	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	_ "github.com/jackc/pgx/v5/stdlib"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"aigw-control-plane/internal/adminapi"
	"aigw-control-plane/internal/auth"
	"aigw-control-plane/internal/ca"
	"aigw-control-plane/internal/compiler"
	"aigw-control-plane/internal/config"
	"aigw-control-plane/internal/crd"
	"aigw-control-plane/internal/crypto"
	"aigw-control-plane/internal/domain"
	"aigw-control-plane/internal/gitops"
	"aigw-control-plane/internal/store"
	"aigw-control-plane/internal/store/memory"
	"aigw-control-plane/internal/store/postgres"
	"aigw-control-plane/internal/validator"
	"aigw-control-plane/internal/xds"
	"aigw-control-plane/web"
	cav1 "go-voy/api/ca/v1"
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

	var (
		adsGRPCSrv *grpc.Server
		caGRPCSrv  *grpc.Server
		certProv   *ca.ServerCertProvider
		httpSrv    *http.Server
		gwPodStore *crd.GatewayPodStore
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
		xdsSrv.SetTrustPolicy(xds.TrustPolicy{
			TrustDomain:            cfg.CA.TrustDomain,
			AllowedServiceAccounts: allowedSAs,
			AllowSameCA:            true,
		})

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
		gwPodStore = ctrl.GatewayPods()
		go ctrl.Run(ctx, cfg.KubernetesPollDuration())
	}

	if cfg.HasComponent("ads") {
		var grpcOpts []grpc.ServerOption
		if certProv != nil {
			grpcOpts = append(grpcOpts, grpc.Creds(credentials.NewTLS(certProv.TLSConfig(true))))
		} else if cfg.GRPCTLS != nil {
			creds, err := loadServerCreds(cfg.GRPCTLS.CAFile, cfg.GRPCTLS.CertFile, cfg.GRPCTLS.KeyFile, cfg.GRPCTLS.RequireClientCertificate)
			if err != nil {
				log.Fatalf("grpc tls: %v", err)
			}
			grpcOpts = append(grpcOpts, grpc.Creds(creds))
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

	if cfg.HasComponent("api") {
		adminToken := os.Getenv(cfg.Auth.AdminTokenEnv)
		jwtMgr := auth.NewJWTManager([]byte(adminToken), 15*time.Minute)
		seedBootstrapAdmin(ctx, cfgStore)
		apiSrv := adminapi.NewServer(adminapi.Options{
			Store:            cfgStore,
			Validator:        val,
			Keys:             keyRing,
			XDS:              xdsSrv,
			JWT:              jwtMgr,
			GitOps:           gitops.NewEngine(cfgStore, val),
			UIHandler:        web.Handler(),
			DB:               db,
			AdminToken:       adminToken,
			AllowInsecureDev: cfg.Auth.AllowInsecureDev,
			K8sMode:          cfg.IsKubernetesMode(),
			GatewayPods:      gwPodStore,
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
	log.Printf("aigw-control-plane started: instance=%s mode=%s k8s_mode=%v components=%v ads=%s http=%s",
		cfg.InstanceID, mode, cfg.IsKubernetesMode(), cfg.Components, cfg.Server.ADSAddress, cfg.Server.HTTPAddress)

	<-ctx.Done()
	if httpSrv != nil {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = httpSrv.Shutdown(shutCtx)
		cancel()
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
		tokBytes, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/token")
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
			APIServerURL: "https://" + host + ":" + port,
			BearerToken:  string(tokBytes),
			Namespace:    cfg.Kubernetes.Namespace,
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
