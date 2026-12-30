// Command aigw-control-plane runs the AI Gateway control plane (REST Admin API
// and Envoy v3 Delta ADS management server).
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
	"sync"
	"syscall"
	"time"

	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	_ "github.com/jackc/pgx/v5/stdlib"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"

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
	"aigw-control-plane/internal/redisro"
	"aigw-control-plane/internal/store"
	"aigw-control-plane/internal/store/memory"
	"aigw-control-plane/internal/store/postgres"
	"aigw-control-plane/internal/validator"
	"aigw-control-plane/internal/xds"
	"aigw-control-plane/web"
	aigwv1 "go-voy/api/aigw/v1"
	cav1 "go-voy/api/ca/v1"
	"go-voy/pkg/routegroup"
	rgruntime "go-voy/pkg/routegroup/runtime"
	"go-voy/pkg/controlplane/ledger"
	"go-voy/pkg/controlplane/pricing"
	"go-voy/pkg/controlplane/reconcile"
	"go-voy/pkg/stats"
)

const shutdownTimeout = 10 * time.Second

func main() {
	cfgPath := flag.String("c", "", "path to control-plane YAML config")
	healthURL := flag.String("healthcheck", "", "probe HTTP health endpoint and exit")
	flag.Parse()

	if *healthURL != "" {
		os.Exit(runHealthcheck(*healthURL))
	}

	if err := run(*cfgPath); err != nil {
		log.Fatalf("%v", err)
	}
}

func run(cfgPath string) error {
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)

	app := &controlPlaneApp{cfg: cfg}
	// LIFO defer order: cancel ctx first so background loops exit, then stop servers and close storage.
	defer app.shutdown(shutdownTimeout)
	defer stop()

	if err := app.start(ctx); err != nil {
		return err
	}

	app.logStarted()
	<-ctx.Done()
	return nil
}

func loadConfig(cfgPath string) (*config.Config, error) {
	if cfgPath != "" {
		return config.Load(cfgPath)
	}
	cfg := &config.Config{}
	cfg.ApplyDefaults()
	return cfg, nil
}

type controlPlaneApp struct {
	cfg *config.Config

	keyRing       *crypto.MasterKeyRing
	cfgStore      store.ConfigStore
	changesCh     <-chan int64
	db            *sql.DB
	ledgerStore   ledger.LedgerStore
	val           *validator.Validator
	comp          *compiler.Compiler
	xdsSrv        *xds.Server
	ingestSrv     *ingest.Server
	statsReg      *stats.Registry
	traceHub      *rgruntime.TraceRing
	certProv      *ca.ServerCertProvider
	grpcOpts      []grpc.ServerOption
	gwPodStore    *crd.GatewayPodStore
	kafkaRunner   *ingest.KafkaRunner
	pricingEngine *pricing.Engine

	// Two-phase shutdown hooks:
	// 1. serverStops run concurrently with a shared timeout to drain ingress/serving components.
	// 2. resourceCleanups run sequentially (LIFO) afterwards to close underlying storage/subscriptions.
	serverStops      []func(context.Context)
	resourceCleanups []func()
}

func (a *controlPlaneApp) addServerStop(fn func(context.Context)) {
	a.serverStops = append(a.serverStops, fn)
}

func (a *controlPlaneApp) addResourceCleanup(fn func()) {
	a.resourceCleanups = append(a.resourceCleanups, fn)
}

func (a *controlPlaneApp) start(ctx context.Context) error {
	if err := a.initCore(ctx); err != nil {
		return err
	}
	if err := a.startCA(ctx); err != nil {
		return err
	}
	if err := a.startK8sController(ctx); err != nil {
		return err
	}
	if err := a.initGRPCServerOptions(); err != nil {
		return err
	}
	a.startPricing(ctx)
	if err := a.startADS(ctx); err != nil {
		return err
	}
	if err := a.startIngest(ctx); err != nil {
		return err
	}
	return a.startAPI(ctx)
}

func (a *controlPlaneApp) shutdown(timeout time.Duration) {
	if len(a.serverStops) > 0 {
		shutCtx, cancel := context.WithTimeout(context.Background(), timeout)
		var wg sync.WaitGroup
		for _, stop := range a.serverStops {
			wg.Add(1)
			go func(fn func(context.Context)) {
				defer wg.Done()
				fn(shutCtx)
			}(stop)
		}
		wg.Wait()
		cancel()
	}
	for i := len(a.resourceCleanups) - 1; i >= 0; i-- {
		a.resourceCleanups[i]()
	}
}

func (a *controlPlaneApp) logStarted() {
	mode := "in-memory (NON-PERSISTENT)"
	if a.db != nil {
		mode = "postgres"
	}
	log.Printf("aigw-control-plane started: instance=%s mode=%s k8s_mode=%v components=%v ads=%s ingest_grpc=%v usage=%s billing=%s ingest_kafka=%v kafka_brokers=%v http=%s chat=/deepseek-chat/ dataplane=%s",
		a.cfg.InstanceID, mode, a.cfg.IsKubernetesMode(), a.cfg.Components, a.cfg.Server.ADSAddress, a.cfg.IngestGRPCEnabled(), a.cfg.Server.UsageAddress, a.cfg.Server.BillingAddress, a.cfg.Ingest.Kafka.Enabled, a.cfg.Ingest.Kafka.Brokers, a.cfg.Server.HTTPAddress, a.cfg.Server.DataPlaneURL)
}

func (a *controlPlaneApp) initCore(ctx context.Context) error {
	var err error
	a.keyRing, err = buildMasterKeyRing(a.cfg)
	if err != nil {
		return fmt.Errorf("master key init: %w", err)
	}

	var cleanupStore func() error
	a.cfgStore, a.changesCh, a.db, cleanupStore, err = openStore(ctx, a.cfg, a.cfg.HasComponent("ads"))
	if err != nil {
		return fmt.Errorf("store init: %w", err)
	}
	if cleanupStore != nil {
		a.addResourceCleanup(func() { _ = cleanupStore() })
	}

	a.comp = compiler.New(a.keyRing)
	a.val = validator.New(a.cfgStore, validator.Policy{
		BaseURL:             a.cfg.BaseURLPolicy(),
		MaxFallbackAttempts: a.cfg.Security.MaxFallbackAttempts,
	})

	requireMTLS := (a.cfg.GRPCTLS != nil && a.cfg.GRPCTLS.RequireClientCertificate) || a.cfg.CA.Enabled
	a.xdsSrv = xds.NewServer(a.cfg.InstanceID, requireMTLS, a.cfgStore, a.comp)

	a.ledgerStore, err = openLedgerStore(ctx, a.cfg, a.db)
	if err != nil {
		return fmt.Errorf("ledger store init: %w", err)
	}

	a.statsReg = stats.NewRegistry()
	a.traceHub = rgruntime.NewTraceRing(rgruntime.TraceKeep)
	if a.cfg.HasComponent("ingest") && a.cfg.IngestGRPCEnabled() {
		a.ingestSrv = ingest.NewServer(a.ledgerStore, a.cfgStore, requireMTLS, a.statsReg)
		a.ingestSrv.SetRouteTraceObserver(func(tr routegroup.RouteTrace) {
			a.traceHub.Push(tr)
		})
	}
	return nil
}

func (a *controlPlaneApp) startCA(ctx context.Context) error {
	if !a.cfg.CA.Enabled {
		return nil
	}
	caInst, caAuth, err := initControlPlaneCA(ctx, a.cfg)
	if err != nil {
		return fmt.Errorf("ca init: %w", err)
	}
	certTTL, err := time.ParseDuration(a.cfg.CA.CertTTL)
	if err != nil || certTTL <= 0 {
		certTTL = ca.DefaultLeafTTL
	}
	dnsNames := a.cfg.CA.DNSNames
	if len(dnsNames) == 0 {
		dnsNames = defaultControlPlaneDNSNames(a.cfg)
	}
	a.certProv, err = ca.NewServerCertProvider(caInst, dnsNames, certTTL)
	if err != nil {
		return fmt.Errorf("ca server cert init: %w", err)
	}
	go a.certProv.RunRotation(ctx)

	allowedSAs := a.cfg.CA.AllowedServiceAccounts
	if len(allowedSAs) == 0 && a.cfg.IsKubernetesMode() {
		ns := a.cfg.Kubernetes.Namespace
		if ns == "" {
			ns = "aigw-system"
		}
		allowedSAs = []string{ns + "/*"}
	}
	trustPolicy := xds.TrustPolicy{
		TrustDomain:            a.cfg.CA.TrustDomain,
		AllowedServiceAccounts: allowedSAs,
		AllowSameCA:            true,
	}
	a.xdsSrv.SetTrustPolicy(trustPolicy)
	if a.ingestSrv != nil {
		a.ingestSrv.SetTrustPolicy(trustPolicy)
	}

	caLn, err := net.Listen("tcp", a.cfg.CA.Address)
	if err != nil {
		return fmt.Errorf("listen ca %s: %w", a.cfg.CA.Address, err)
	}
	caGRPCSrv := grpc.NewServer(grpc.Creds(credentials.NewTLS(a.certProv.TLSConfig(false))))
	cav1.RegisterCertificateAuthorityServer(caGRPCSrv, ca.NewServer(caInst, caAuth))
	go func() {
		if err := caGRPCSrv.Serve(caLn); err != nil {
			log.Printf("ca server stopped: %v", err)
		}
	}()
	a.addServerStop(grpcStopFunc("ca", caGRPCSrv))
	return nil
}

func (a *controlPlaneApp) startK8sController(ctx context.Context) error {
	if !a.cfg.IsKubernetesMode() {
		return nil
	}
	rec := crd.NewReconciler(a.cfgStore, a.val, a.keyRing)
	ctrl, err := crd.NewInClusterController(rec, a.cfg.Kubernetes.Namespace, a.cfg.Kubernetes.GatewayLabelSelector)
	if err != nil {
		return fmt.Errorf("k8s controller init: %w", err)
	}
	ctrl.EnableLeaderElection(a.cfg.InstanceID, "aigw-control-plane-leader")
	a.gwPodStore = ctrl.GatewayPods()
	go ctrl.Run(ctx, a.cfg.KubernetesPollDuration())
	return nil
}

func (a *controlPlaneApp) initGRPCServerOptions() error {
	if !a.cfg.HasComponent("ads") && !(a.cfg.HasComponent("ingest") && a.cfg.IngestGRPCEnabled()) {
		return nil
	}
	opts, err := buildGRPCServerOptions(a.cfg, a.certProv)
	if err != nil {
		return fmt.Errorf("grpc tls: %w", err)
	}
	a.grpcOpts = opts
	return nil
}

func (a *controlPlaneApp) startPricing(ctx context.Context) {
	if !a.cfg.HasComponent("ingest") && !a.cfg.HasComponent("api") {
		return
	}
	pricingCatalog := pricing.NewCatalog(pricing.CatalogOptions{
		CatalogURL: a.cfg.Pricing.CatalogURL,
		CacheDir:   a.cfg.Pricing.CacheDir,
		StaleTTL:   a.cfg.PricingSyncDuration(),
	})
	a.pricingEngine = pricing.NewEngine(pricingCatalog)
	if a.comp != nil {
		a.comp.SetPricingEngine(a.pricingEngine)
	}
	if aware, ok := a.ledgerStore.(ledger.PricingEngineAware); ok {
		aware.SetPricingEngine(a.pricingEngine)
	}
	if a.cfg.PricingAutoSyncEnabled() {
		pricingCatalog.StartAutoSync(ctx, a.cfg.PricingSyncDuration(), a.cfg.PricingSyncOnStartEnabled())
	}
}

func (a *controlPlaneApp) startADS(ctx context.Context) error {
	if !a.cfg.HasComponent("ads") {
		return nil
	}
	adsLn, err := net.Listen("tcp", a.cfg.Server.ADSAddress)
	if err != nil {
		return fmt.Errorf("listen ads %s: %w", a.cfg.Server.ADSAddress, err)
	}
	adsOpts := append([]grpc.ServerOption{
		grpc.MaxRecvMsgSize(128 * 1024 * 1024),
		grpc.MaxSendMsgSize(128 * 1024 * 1024),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			Time:                  30 * time.Second,
			Timeout:               10 * time.Second,
			MaxConnectionAge:      30 * time.Minute,
			MaxConnectionAgeGrace: 10 * time.Second,
		}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             15 * time.Second,
			PermitWithoutStream: true,
		}),
	}, a.grpcOpts...)
	adsGRPCSrv := grpc.NewServer(adsOpts...)
	discoveryv3.RegisterAggregatedDiscoveryServiceServer(adsGRPCSrv, a.xdsSrv)

	go a.xdsSrv.RunSyncLoop(ctx, a.changesCh, a.cfg.CompileDebounceDuration(), a.cfg.ReconcilePollDuration())
	go func() {
		if err := adsGRPCSrv.Serve(adsLn); err != nil {
			log.Printf("ads server stopped: %v", err)
		}
	}()
	a.addServerStop(func(stopCtx context.Context) {
		a.xdsSrv.Close()
		grpcStopFunc("ads", adsGRPCSrv)(stopCtx)
	})
	return nil
}

func (a *controlPlaneApp) startIngest(ctx context.Context) error {
	if !a.cfg.HasComponent("ingest") {
		return nil
	}
	if a.cfg.IngestGRPCEnabled() {
		usageLn, err := net.Listen("tcp", a.cfg.Server.UsageAddress)
		if err != nil {
			return fmt.Errorf("listen usage %s: %w", a.cfg.Server.UsageAddress, err)
		}
		billingLn, err := net.Listen("tcp", a.cfg.Server.BillingAddress)
		if err != nil {
			_ = usageLn.Close()
			return fmt.Errorf("listen billing %s: %w", a.cfg.Server.BillingAddress, err)
		}
		usageGRPCSrv := grpc.NewServer(a.grpcOpts...)
		aigwv1.RegisterUsageIngestServer(usageGRPCSrv, a.ingestSrv)
		billingGRPCSrv := grpc.NewServer(a.grpcOpts...)
		aigwv1.RegisterBillingIngestServer(billingGRPCSrv, a.ingestSrv)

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
		a.addServerStop(grpcStopFunc("usage ingest", usageGRPCSrv))
		a.addServerStop(grpcStopFunc("billing ingest", billingGRPCSrv))
	}
	if a.cfg.Ingest.Kafka.Enabled {
		var err error
		a.kafkaRunner, err = ingest.NewKafkaRunner(ctx, a.cfg.Ingest.Kafka, a.ledgerStore, a.cfgStore, a.statsReg)
		if err != nil {
			return fmt.Errorf("ingest kafka init: %w", err)
		}
		a.kafkaRunner.SetRouteTraceObserver(func(tr routegroup.RouteTrace) {
			a.traceHub.Push(tr)
		})
		a.kafkaRunner.Start(ctx)
		a.addServerStop(func(context.Context) { a.kafkaRunner.Close() })
	}
	go reconcile.NewSweeper(a.ledgerStore, a.statsReg).Run(ctx, a.cfg.SweepDuration())
	return nil
}

func (a *controlPlaneApp) startAPI(ctx context.Context) error {
	if !a.cfg.HasComponent("api") {
		return nil
	}
	adminToken := os.Getenv(a.cfg.Auth.AdminTokenEnv)
	jwtEnv := a.cfg.Auth.JWTSecretEnv
	if jwtEnv == "" {
		jwtEnv = "AIGW_JWT_SECRET"
	}
	jwtSecret := os.Getenv(jwtEnv)
	if jwtSecret == "" {
		jwtSecret = adminToken
	}
	jwtMgr := auth.NewJWTManager([]byte(jwtSecret), 15*time.Minute)

	var oidcProv auth.OIDCProvider
	if a.cfg.Auth.OIDC != nil && a.cfg.Auth.OIDC.IssuerURL != "" {
		var clientSecret string
		if a.cfg.Auth.OIDC.ClientSecretEnv != "" {
			clientSecret = os.Getenv(a.cfg.Auth.OIDC.ClientSecretEnv)
		}
		p, err := auth.NewGenericOIDCProvider(auth.OIDCConfig{
			IssuerURL:    a.cfg.Auth.OIDC.IssuerURL,
			ClientID:     a.cfg.Auth.OIDC.ClientID,
			ClientSecret: clientSecret,
			RedirectURL:  a.cfg.Auth.OIDC.RedirectURL,
			Scopes:       a.cfg.Auth.OIDC.Scopes,
		})
		if err != nil {
			return fmt.Errorf("oidc init: %w", err)
		}
		oidcProv = p
	}

	seedBootstrapAdmin(ctx, a.cfgStore)
	chatHandler := chatpage.New(chatpage.Options{
		DataPlaneURL: a.cfg.Server.DataPlaneURL,
		ChatDemoZip:  a.cfg.Server.ChatDemoZip,
		TeamResolver: func(ctx context.Context, keyID string) (string, bool) {
			vk, err := a.cfgStore.GetVirtualKey(ctx, keyID)
			if err != nil || vk == nil || strings.TrimSpace(vk.TeamID) == "" {
				return "", false
			}
			return strings.TrimSpace(vk.TeamID), true
		},
	})
	var kafkaHealthy func() bool
	if a.kafkaRunner != nil {
		kafkaHealthy = a.kafkaRunner.Healthy
	}
	var redisReader redisro.Reader
	if strings.TrimSpace(a.cfg.Storage.Redis.Address) != "" {
		opTimeout, _ := time.ParseDuration(a.cfg.Storage.Redis.OperationTimeout)
		var rUser, rPass string
		if a.cfg.Storage.Redis.UsernameEnv != "" {
			rUser = os.Getenv(a.cfg.Storage.Redis.UsernameEnv)
		}
		if a.cfg.Storage.Redis.PasswordEnv != "" {
			rPass = os.Getenv(a.cfg.Storage.Redis.PasswordEnv)
		}
		cli, err := redisro.NewClient(redisro.Config{
			Address:          a.cfg.Storage.Redis.Address,
			DB:               a.cfg.Storage.Redis.DB,
			Username:         rUser,
			Password:         rPass,
			TLSCAFile:        a.cfg.Storage.Redis.TLSCAFile,
			OperationTimeout: opTimeout,
		})
		if err != nil {
			log.Printf("warning: read-only redis init failed (degrading effective-limits to static mode): %v", err)
		} else if cli != nil {
			redisReader = cli
			a.addResourceCleanup(func() { _ = cli.Close() })
		}
	}
	apiSrv := adminapi.NewServer(adminapi.Options{
		Store:              a.cfgStore,
		Ledger:             a.ledgerStore,
		Pricing:            a.pricingEngine,
		TraceHub:           a.traceHub,
		Stats:              a.statsReg,
		Validator:          a.val,
		Keys:               a.keyRing,
		XDS:                a.xdsSrv,
		JWT:                jwtMgr,
		OIDC:               oidcProv,
		GitOps:             gitops.NewEngine(a.cfgStore, a.val),
		UIHandler:          web.Handler(),
		ChatHandler:        chatHandler,
		DB:                 a.db,
		RedisRO:            redisReader,
		KafkaHealthCheck:   kafkaHealthy,
		AdminToken:         adminToken,
		AllowInsecureDev:   a.cfg.Auth.AllowInsecureDev,
		AllowRegistration:  a.cfg.Auth.AllowRegistration,
		K8sMode:            a.cfg.IsKubernetesMode(),
		GatewayPods:        a.gwPodStore,
		DataPlaneURL:       a.cfg.Server.DataPlaneURL,
		PublicDataPlaneURL: a.cfg.Server.PublicDataPlaneURL,
	})
	httpLn, err := net.Listen("tcp", a.cfg.Server.HTTPAddress)
	if err != nil {
		return fmt.Errorf("listen http %s: %w", a.cfg.Server.HTTPAddress, err)
	}
	httpSrv := &http.Server{
		Addr:              a.cfg.Server.HTTPAddress,
		Handler:           apiSrv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		if err := httpSrv.Serve(httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("http server stopped: %v", err)
		}
	}()
	a.addServerStop(func(shutCtx context.Context) {
		_ = httpSrv.Shutdown(shutCtx)
	})
	return nil
}

func grpcStopFunc(name string, srv *grpc.Server) func(context.Context) {
	return func(ctx context.Context) {
		done := make(chan struct{})
		go func() {
			srv.GracefulStop()
			close(done)
		}()
		select {
		case <-done:
		case <-ctx.Done():
			log.Printf("%s gRPC server graceful stop timed out; forcing stop", name)
			srv.Stop()
		}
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
		if host == "" || port == "" {
			return nil, nil, errors.New("KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT must be set in kubernetes mode")
		}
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
		if !pool.AppendCertsFromPEM(caBytes) {
			return nil, nil, errors.New("parse serviceaccount ca: no valid PEM certificates found")
		}
		k8sCfg := &ca.K8sSyncConfig{
			APIServerURL:    "https://" + net.JoinHostPort(host, port),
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

func openStore(ctx context.Context, cfg *config.Config, subscribeChanges bool) (store.ConfigStore, <-chan int64, *sql.DB, func() error, error) {
	dsn := os.Getenv(cfg.Storage.Postgres.DSNEnv)
	if dsn == "" {
		if cfg.Storage.Postgres.Require {
			return nil, nil, nil, nil, fmt.Errorf("storage.postgres.require is true, but %s is empty", cfg.Storage.Postgres.DSNEnv)
		}
		log.Printf("WARNING: %s is empty; running with IN-MEMORY config store (NON-PERSISTENT)", cfg.Storage.Postgres.DSNEnv)
		ms := memory.New()
		var (
			ch      <-chan int64
			cleanup func() error
		)
		if subscribeChanges {
			var unsub func()
			ch, unsub = ms.SubscribeChanges()
			cleanup = func() error {
				unsub()
				return nil
			}
		}
		return ms, ch, nil, cleanup, nil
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

	var ch <-chan int64
	if subscribeChanges {
		var err error
		ch, err = pgStore.ListenChanges(ctx)
		if err != nil {
			_ = db.Close()
			return nil, nil, nil, nil, fmt.Errorf("listen postgres changes: %w", err)
		}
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
		if !pool.AppendCertsFromPEM(caBytes) {
			return nil, fmt.Errorf("parse ca file %q: no valid PEM certificates found", caFile)
		}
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
	if _, err := st.UpsertUser(ctx, domain.CPUser{
		UserID:          "usr_admin",
		Username:        "admin",
		Email:           email,
		PasswordHash:    hash,
		IsPlatformAdmin: true,
		Status:          "ACTIVE",
	}); err != nil {
		log.Printf("WARNING: failed to seed bootstrap admin user: %v", err)
	}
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
