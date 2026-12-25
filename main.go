package main

import (
	"context"
	"crypto/sha256"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"rauth/internal/clusterconfig"
	"rauth/internal/core"
	"rauth/internal/eventstore"
	"rauth/internal/hahealth"
	"rauth/internal/handlers"
	"rauth/internal/middleware"
	"strings"
	"syscall"
	"time"

	"github.com/labstack/echo/v5"
	echoMiddleware "github.com/labstack/echo/v5/middleware"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

//go:embed static/*
var staticFS embed.FS

//go:embed templates/*
var templateFS embed.FS

func main() {
	// Initialize the structured logger before parsing config so the
	// getEnvInt/getEnvBool warnings about invalid env values are emitted through
	// the same handler (LOG_LEVEL is read directly here since LoadConfig hasn't
	// run yet; parseLogLevel defaults to Info on an empty value). A text handler
	// keeps logs human-readable in `docker logs`/journald.
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: parseLogLevel(os.Getenv("LOG_LEVEL"))}))
	slog.SetDefault(logger)

	cfg := core.LoadConfig()
	nodeMaterial, err := loadClusterBootstrap(cfg)
	if err != nil {
		slog.Error("Cluster host configuration failed", "error", err)
		os.Exit(1)
	}

	// Fail fast on a missing/weak server secret: it derives the AES key for
	// session tokens and 2FA secrets, so an empty value is catastrophic.
	if err := validateServerSecret(cfg.ServerSecret); err != nil {
		slog.Error("Invalid SERVER_SECRET", "error", err)
		os.Exit(1)
	}
	if publishedServerSecret(cfg.ServerSecret) {
		slog.Error("SERVER_SECRET is the value older docker-compose.yml files of this project contained, so everyone can read it. Set a new one, see docs/troubleshooting.md")
	}

	// Fail fast on an empty cookie domain list: CookieDomains[0] is used for
	// every session cookie and as the WebAuthn RPID, so an empty COOKIE_DOMAIN
	// would otherwise panic at runtime on the first login.
	if len(cfg.CookieDomains) == 0 {
		slog.Error("COOKIE_DOMAIN must contain at least one domain")
		os.Exit(1)
	}

	if err := cfg.ValidateLimits(); err != nil {
		slog.Error("Invalid configuration", "error", err)
		os.Exit(1)
	}

	if err := cfg.ValidateSSO(); err != nil {
		slog.Error("Invalid SSO enrollment configuration", "error", err)
		os.Exit(1)
	}

	// Apply the configurable bcrypt cost (BCRYPT_COST).
	core.SetBcryptCost(cfg.BcryptCost)

	// Load the common-password blocklist if enabled (PWD_CHECK_COMMON).
	core.InitCommonPasswords(cfg.CheckCommonPasswords)
	reportTailscaleBypass(cfg)

	initializeDatabase := core.InitPostgres
	if nodeMaterial != nil && nodeMaterial.Config().Role == clusterconfig.Worker {
		initializeDatabase = core.InitPostgresWorker
	}
	if err := initializeDatabase(cfg); err != nil {
		slog.Error("Postgres initialization failed", "error", err)
		os.Exit(1)
	}
	if err := core.InitAuthenticationState(cfg); err != nil {
		slog.Error("Authentication authority initialization failed", "error", err)
		os.Exit(1)
	}

	if err := core.InitWebAuthn(cfg); err != nil {
		slog.Error("WebAuthn initialization failed", "error", err)
		if nodeMaterial != nil {
			os.Exit(1)
		}
	}

	// The WAF kill switch applies on every role, workers included.
	core.SetWAFKillSwitch(cfg.WAFDisabled)

	// Startup Initialization
	var cluster *clusterRuntime
	if nodeMaterial != nil {
		cluster, err = newClusterRuntime(context.Background(), cfg, nodeMaterial)
		if err != nil {
			slog.Error("Cluster runtime could not start")
			os.Exit(1)
		}
		defer cluster.Close()
	}
	if nodeMaterial == nil || nodeMaterial.Config().Role == clusterconfig.Control {
		if err := core.EnsureDefaultIPFeed(core.Ctx); err != nil {
			slog.Error("Default IP feed initialization failed; refusing unrestricted public startup", "error", err)
			os.Exit(1)
		}

	}
	stopSync := func() {}
	if nodeMaterial == nil {
		stopSync = initializeSystem(cfg)
	} else if nodeMaterial.Config().Role == clusterconfig.Control {
		stopSync = initializeSystemMode(cfg, true)
	}
	defer stopSync()

	e := echo.New()

	// Configure real IP extraction from headers behind reverse proxies
	if len(cfg.TrustedProxies) == 0 {
		slog.Warn("TRUSTED_PROXIES is not set; using legacy smart mode: forwarding headers are trusted from any private-network peer, and enabled TRUST_* flags apply to every peer. Set TRUSTED_PROXIES to your reverse proxy's IP.")
	}
	e.IPExtractor = CreateIPExtractor(cfg)

	// Setup everything
	var localStats handlers.StatsSource
	if cluster == nil {
		// Standalone servers have no cluster event store; keep bounded
		// process-local statistics so the admin Stats page still works.
		local := eventstore.NewLocalStats()
		localStats = local
		setupMiddlewareEventSink(e, cfg, nil, local.Record)
	} else {
		e.Use(cluster.AdminRelay(cfg))
		setupMiddlewareEventSink(e, cfg, cluster.worker, cluster.events.record)
	}
	setupRenderer(e)
	var policyStatus func(context.Context) (any, error)
	if cluster != nil && cluster.policyState != nil {
		policyStatus = cluster.policyState.overview
		core.PolicySchemaV2Ready = cluster.policyState.schemaV2Ready
		core.PolicySchemaReady = cluster.policyState.schemaReady
	} else if cluster != nil {
		// Admin writes are relayed to the controller; never open the gate here.
		core.PolicySchemaV2Ready = func(context.Context) (bool, error) { return false, nil }
		core.PolicySchemaReady = func(context.Context, int) (bool, error) { return false, nil }
	}
	var requestEvents handlers.RequestEventSource
	if cluster != nil && cluster.events != nil {
		requestEvents = cluster.events
	}
	var haStatus func() hahealth.View
	if cluster != nil && cluster.haObserver != nil {
		haStatus = cluster.haObserver.View
	}
	setupRoutesWithStats(e, cfg, cluster != nil && cluster.spec.Role == clusterconfig.Worker, policyStatus, requestEvents, localStats, haStatus)
	if cluster != nil {
		e.GET("/health", cluster.Health)
		e.GET("/livez", func(c *echo.Context) error { return c.NoContent(http.StatusOK) })
	}

	// Echo v5 no longer owns an http.Server; rauth keeps its own so the
	// timeouts and graceful shutdown stay explicit.
	publicServer := &http.Server{Addr: cfg.ListenAddr, Handler: e, ReadHeaderTimeout: readHeaderTimeout}
	configureServerTimeouts(publicServer)

	var privateServer *http.Server
	if cluster == nil {
		go func() {
			if err := publicServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				slog.Error("HTTP server stopped", "error", err)
				os.Exit(1)
			}
		}()
	} else {
		privateServer, err = cluster.StartHTTP(e, publicServer)
		if err != nil {
			slog.Error("Cluster listeners could not bind")
			os.Exit(1)
		}
	}
	// After the schema gate is wired and receipts are reported, so the default
	// WAF policy is never published before every node supports it.
	if nodeMaterial == nil || nodeMaterial.Config().Role == clusterconfig.Control {
		core.StartWAFDefaults(core.Ctx)
	}

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt, syscall.SIGTERM)
	if cluster == nil {
		<-quit
	} else {
		select {
		case <-quit:
		case <-cluster.ctx.Done():
		}
	}
	slog.Info("Shutdown signal received, draining connections")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if privateServer != nil {
		if privateServer.Shutdown(ctx) != nil {
			_ = privateServer.Close()
		}
	}
	if err := publicServer.Shutdown(ctx); err != nil {
		slog.Warn("HTTP server did not drain in time; closing", "error", err)
		_ = publicServer.Close()
	}
}

// knownPlaceholderSecrets are example values shipped in docs/config templates.
// Running with one of them makes every session cookie and stored TOTP secret
// decryptable by anyone who has read the docs.
var knownPlaceholderSecrets = []string{
	"your_random_32_character_secret_here",
	"your_32char_secure_random_key_here",
	"change_me",
	"changeme",
	"secret",
}

// validateServerSecret rejects missing, short, placeholder and trivially
// low-entropy secrets. SERVER_SECRET derives the AES key for session tokens and
// 2FA secrets, so a weak value is catastrophic.
func validateServerSecret(secret string) error {
	if len(secret) < 16 {
		return fmt.Errorf("must be at least 16 characters (got %d)", len(secret))
	}
	lower := strings.ToLower(secret)
	for _, p := range knownPlaceholderSecrets {
		if lower == p {
			return fmt.Errorf("is a documented placeholder value; generate one with `openssl rand -hex 32`")
		}
	}
	distinct := map[rune]bool{}
	for _, r := range secret {
		distinct[r] = true
	}
	if len(distinct) < 8 {
		return fmt.Errorf("has too little variety (%d distinct characters); generate one with `openssl rand -hex 32`", len(distinct))
	}
	return nil
}

// publishedServerSecret recognizes, by its SHA-256, the value that
// docker-compose.yml and example.env contained until January 2026. It is only
// reported: refusing it would take older installations offline with an update.
func publishedServerSecret(secret string) bool {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(secret))) == "3dbcb127a5282c6cde34fc59f922799617834da9c6e5d6bd4dae8d50dcd75e42"
}

// configureServerTimeouts bounds how long a client may hold a connection.
// Without them a slow or idle client keeps a goroutine and socket forever,
// and every protected app depends on this forward-auth server answering.
const readHeaderTimeout = 10 * time.Second

func configureServerTimeouts(s *http.Server) {
	s.ReadHeaderTimeout = readHeaderTimeout
	s.ReadTimeout = 30 * time.Second
	s.WriteTimeout = 30 * time.Second
	s.IdleTimeout = 120 * time.Second
	s.MaxHeaderBytes = 64 << 10
}

// parseLogLevel maps a LOG_LEVEL string to an slog.Level (defaults to Info).
func parseLogLevel(level string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func setupMiddleware(e *echo.Echo, cfg *core.Config) { setupMiddlewarePolicy(e, cfg, nil) }
func setupMiddlewarePolicy(e *echo.Echo, cfg *core.Config, pinner middleware.PolicyPinner) {
	setupMiddlewareEventSink(e, cfg, pinner, nil)
}
func setupMiddlewareEventSink(e *echo.Echo, cfg *core.Config, pinner middleware.PolicyPinner, sink func(core.RequestEvent)) {
	// The bounded request-feed observer wraps the security chain so rejected
	// forward-auth requests are visible too. Secure headers and BodyLimit then
	// run first, followed by Client Hints
	// and the request logger, then Recover and CSRF last. Keeping the logger
	// ahead of Recover/CSRF ensures every request — including CSRF rejections —
	// is logged.
	e.Use(middleware.RequestFeedSink(cfg, core.BurstAlertSink(cfg, sink)))
	if pinner != nil {
		admission := middleware.WorkerPolicyAdmission(cfg, pinner)
		e.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
			pinned := admission(next)
			return func(c *echo.Context) error {
				path := c.Request().URL.Path
				if path == "/health" || path == "/livez" || path == "/metrics" || strings.HasPrefix(path, "/static/") {
					return next(c)
				}
				return pinned(c)
			}
		})
	}
	e.Use(requestIDMiddleware)
	setupSecurityMiddleware(e, cfg)
	setupClientHintsMiddleware(e)
	setupLoggingMiddleware(e)
	e.Use(echoMiddleware.Recover())
	setupErrorHandlers(e, cfg)
	setupCSRFMiddleware(e, cfg)
}

func setupSecurityMiddleware(e *echo.Echo, cfg *core.Config) {
	// Security headers and hardening. Secure()'s defaults leave HSTS disabled
	// and set no CSP, so configure both explicitly. Scripts load only from
	// /static (no inline scripts, so injected markup cannot run code); inline
	// styles stay allowed because the templates use style="" attributes.
	formActionSources := strings.Join(cfg.CSPFormActionSources(), " ")
	e.Use(echoMiddleware.SecureWithConfig(echoMiddleware.SecureConfig{
		XSSProtection:      "1; mode=block",
		ContentTypeNosniff: "nosniff",
		XFrameOptions:      "SAMEORIGIN",
		// HSTS with preload is a hard-to-reverse commitment: it emits
		// `includeSubDomains; preload`, so every subdomain of COOKIE_DOMAIN MUST
		// be served exclusively over HTTPS before this is left enabled (and
		// before submitting the domain to the preload list). If any subdomain
		// needs plain HTTP, set HSTSPreloadEnabled:false and/or lower HSTSMaxAge.
		HSTSMaxAge:            31536000,
		HSTSPreloadEnabled:    true,
		ContentSecurityPolicy: "default-src 'self'; script-src 'self'; object-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'self'; form-action " + formActionSources + "; frame-ancestors 'self'",
	}))
	// Pages carry TOTP seeds, invite links, user lists and audit entries; none
	// of it may stay in a browser or proxy cache after sign-out.
	e.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			if !strings.HasPrefix(c.Request().URL.Path, "/static/") {
				c.Response().Header().Set("Cache-Control", "no-store")
			}
			return next(c)
		}
	})
	e.Use(echoMiddleware.BodyLimit(1 << 20)) // 1 MiB
}

func setupCSRFMiddleware(e *echo.Echo, cfg *core.Config) {
	// 1. Origin-based protection (net/http CrossOriginProtection): rejects
	// state-changing requests whose Sec-Fetch-Site / Origin show they come from
	// another origin — including same-site sibling subdomains, which share the
	// session cookie and could otherwise plant a matching double-submit cookie.
	trusted := trustedCSRFOrigins(cfg)
	e.Use(echo.WrapMiddleware(newCrossOriginProtection(trusted).Handler))

	// 2. Token-based protection for clients that send neither header. The
	// __Host- prefix pins the cookie to this exact host so no other subdomain
	// can set or overwrite it.
	e.Use(echoMiddleware.CSRFWithConfig(echoMiddleware.CSRFConfig{ // #nosec G101
		TokenLookup:    "header:X-CSRF-Token,form:csrf",
		CookieName:     "__Host-csrf",
		CookiePath:     "/",
		CookieHTTPOnly: true,
		CookieSecure:   true,
		CookieSameSite: http.SameSiteLaxMode,
		// Echo v5 runs its own Sec-Fetch-Site check first and rejects same-site
		// requests unless the origin is trusted here as well.
		TrustedOrigins: trusted,
	}))
}

// trustedCSRFOrigins normalises CSRF_TRUSTED_ORIGINS. Invalid entries are
// logged and skipped so both CSRF layers trust exactly the same origins.
func trustedCSRFOrigins(cfg *core.Config) []string {
	var trusted []string
	for _, origin := range cfg.CSRFTrustedOrigins {
		origin = normalizeOrigin(origin)
		if err := http.NewCrossOriginProtection().AddTrustedOrigin(origin); err != nil {
			slog.Warn("Ignoring invalid CSRF_TRUSTED_ORIGINS entry", "origin", origin, "error", err)
			continue
		}
		trusted = append(trusted, origin)
	}
	return trusted
}

// normalizeOrigin converts a configured origin to the form browsers send in
// the Origin header: lowercase scheme and host, no default port, no trailing
// slash. Unparseable values are returned trimmed so validation can reject them.
func normalizeOrigin(origin string) string {
	origin = strings.TrimSuffix(strings.TrimSpace(origin), "/")
	u, err := url.Parse(origin)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return origin
	}
	scheme, host, port := strings.ToLower(u.Scheme), strings.ToLower(u.Hostname()), u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	u.Scheme, u.Host = scheme, host
	return u.String()
}

// newCrossOriginProtection builds the origin check for the given trusted origins.
func newCrossOriginProtection(trusted []string) *http.CrossOriginProtection {
	cop := http.NewCrossOriginProtection()
	for _, origin := range trusted {
		_ = cop.AddTrustedOrigin(origin) // validated by trustedCSRFOrigins
	}
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slog.Warn("Cross-origin state-changing request blocked", "path", r.URL.Path, "origin", r.Header.Get("Origin"), "sec_fetch_site", r.Header.Get("Sec-Fetch-Site"))
		http.Error(w, "Cross-origin request blocked", http.StatusForbidden)
	}))
	return cop
}

func setupLoggingMiddleware(e *echo.Echo) {
	// Structured logging middleware
	e.Use(echoMiddleware.RequestLoggerWithConfig(echoMiddleware.RequestLoggerConfig{
		LogStatus:   true,
		LogURI:      true,
		LogMethod:   true,
		LogRemoteIP: true,
		LogLatency:  true,
		HandleError: true,
		LogValuesFunc: func(c *echo.Context, v echoMiddleware.RequestLoggerValues) error {
			req := c.Request()

			// client_ip is the IP resolved by CreateIPExtractor (honouring the
			// configured trust settings). The raw forwarding headers are logged
			// only when present so the common case stays uncluttered and, when
			// the resolved IP looks wrong, the chain is visible for debugging.
			attrs := []slog.Attr{
				slog.String("client_ip", v.RemoteIP),
				slog.String("method", v.Method),
				slog.String("uri", redactURI(v.URI)),
				slog.Int("status", v.Status),
				slog.Duration("latency", v.Latency),
				slog.String("request_id", requestID(c)),
				slog.String("geo", core.GetCountryCode(v.RemoteIP)),
			}
			if xff := req.Header.Get("X-Forwarded-For"); xff != "" {
				attrs = append(attrs, slog.String("x_forwarded_for", xff))
			}
			if xri := req.Header.Get("X-Real-IP"); xri != "" {
				attrs = append(attrs, slog.String("x_real_ip", xri))
			}
			if cf := req.Header.Get("CF-Connecting-IP"); cf != "" {
				attrs = append(attrs, slog.String("cf_ip", cf))
			}

			level := slog.LevelInfo
			msg := "request"
			if v.Error != nil {
				level = slog.LevelError
				msg = "request error"
				attrs = append(attrs, slog.String("err", v.Error.Error()))
			}
			slog.LogAttrs(req.Context(), level, msg, attrs...)
			return nil
		},
	}))
}

// sensitiveQueryParams are query parameters that carry bearer secrets (e.g.
// single-use invite tokens) and must never reach the logs.
var sensitiveQueryParams = []string{"token", "code", "state", "transaction", "rd"}

// redactURI masks sensitive query parameter values in a request URI.
func redactURI(uri string) string {
	path, rawQuery, found := strings.Cut(uri, "?")
	if !found {
		return uri
	}
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return path + "?[unparseable]"
	}
	redacted := false
	for _, p := range sensitiveQueryParams {
		if values.Has(p) {
			values.Set(p, "REDACTED")
			redacted = true
		}
	}
	if !redacted {
		return uri
	}
	return path + "?" + values.Encode()
}

func setupClientHintsMiddleware(e *echo.Echo) {
	// User-Agent Client Hints negotiation middleware
	e.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			c.Response().Header().Set("Accept-CH", "Sec-CH-UA-Platform, Sec-CH-UA-Mobile, Sec-CH-UA-Model")

			// Only negotiate Critical-CH on idempotent GET/HEAD requests to prevent non-idempotent retries (like POST logins)
			if c.Request().Method == http.MethodGet || c.Request().Method == http.MethodHead {
				c.Response().Header().Set("Critical-CH", "Sec-CH-UA-Platform, Sec-CH-UA-Mobile, Sec-CH-UA-Model")
			}

			c.Response().Header().Add("Vary", "Sec-CH-UA-Platform")
			c.Response().Header().Add("Vary", "Sec-CH-UA-Mobile")
			c.Response().Header().Add("Vary", "Sec-CH-UA-Model")
			return next(c)
		}
	})
}

func setupErrorHandlers(e *echo.Echo, cfg *core.Config) {
	// Custom HTTP Error Handler
	e.HTTPErrorHandler = func(c *echo.Context, err error) {
		if resp, uerr := echo.UnwrapResponse(c.Response()); uerr == nil && resp.Committed {
			return
		}
		code := http.StatusInternalServerError
		message := "An unexpected error occurred."
		// echo.StatusCode covers *echo.HTTPError and the predefined router
		// errors (echo.ErrNotFound, echo.ErrMethodNotAllowed), which are not
		// *echo.HTTPError in v5 and would otherwise all become 500s.
		if sc := echo.StatusCode(err); sc != 0 {
			code = sc
			message = http.StatusText(sc)
		}
		var he *echo.HTTPError
		if errors.As(err, &he) && he.Message != "" {
			message = he.Message
		}

		// API and forward-auth endpoints expect machine-readable responses, not
		// the HTML error page. The /rauthvalidate endpoint in particular is
		// polled by nginx auth_request and must stay body-less.
		path := c.Request().URL.Path
		switch {
		case path == "/rauthvalidate":
			_ = c.NoContent(code)
			return
		case strings.HasPrefix(path, "/webauthn/") || path == "/metrics" || path == "/health" || wantsJSON(c.Request()):
			if jsonErr := c.JSON(code, map[string]interface{}{"error": message, "code": code}); jsonErr != nil {
				slog.Error("Failed to render JSON error", "error", jsonErr)
			}
			return
		}

		errorData := map[string]interface{}{
			"Code":    code,
			"Title":   "Error",
			"Message": "An unexpected error occurred.",
			"Icon":    "bi-exclamation-triangle",
			"Color":   "warning",
		}

		switch code {
		case http.StatusNotFound:
			errorData["Title"] = "Page Not Found"
			errorData["Message"] = "The identity you are looking for does not exist or has moved to another dimension."
			errorData["Icon"] = "bi-exclamation-octagon"
			errorData["Color"] = "danger"
		case http.StatusForbidden:
			errorData["Title"] = "Access Forbidden"
			errorData["Message"] = "You do not have the required clearance to access this sector."
			errorData["Icon"] = "bi-shield-lock"
			errorData["Color"] = "danger"
		case http.StatusInternalServerError:
			errorData["Title"] = "System Error"
			errorData["Message"] = "Something went wrong in the core. Our engineers have been notified."
			errorData["Icon"] = "bi-cpu"
			errorData["Color"] = "primary"
		default:
			// Generic handler for other codes
			errorData["Title"] = http.StatusText(code)
		}
		addErrorContext(c, cfg, code, errorData)

		if renderErr := c.Render(code, "error.html", errorData); renderErr != nil {
			slog.Error("Failed to render error page", "error", renderErr)
		}
	}
}

// wantsJSON reports whether the client asked for a JSON error, as the console
// pages do when they submit forms with fetch so they can show the message
// in place instead of navigating to the error page.
func wantsJSON(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "application/json")
}

func setupRoutes(e *echo.Echo, cfg *core.Config) { setupRoutesRole(e, cfg, false) }
func setupRoutesRole(e *echo.Echo, cfg *core.Config, worker bool) {
	setupRoutesWithPolicyStatus(e, cfg, worker, nil)
}
func setupRoutesWithPolicyStatus(e *echo.Echo, cfg *core.Config, worker bool, readStatus func(context.Context) (any, error)) {
	setupRoutesWithEventHistory(e, cfg, worker, readStatus, nil, nil)
}
func setupRoutesWithEventHistory(e *echo.Echo, cfg *core.Config, worker bool, readStatus func(context.Context) (any, error), events handlers.RequestEventSource, readHA func() hahealth.View) {
	setupRoutesWithStats(e, cfg, worker, readStatus, events, nil, readHA)
}
func setupRoutesWithStats(e *echo.Echo, cfg *core.Config, worker bool, readStatus func(context.Context) (any, error), events handlers.RequestEventSource, localStats handlers.StatsSource, readHA func() hahealth.View) {
	e.GET("/static/*", echo.WrapHandler(http.FileServer(http.FS(noDirListingFS{staticFS}))))

	authHandler := &handlers.AuthHandler{Cfg: cfg}
	adminHandler := &handlers.AdminHandler{Cfg: cfg, ReadPolicyStatus: readStatus, RequestEvents: events, LocalStats: localStats, ReadHAStatus: readHA}
	profileHandler := &handlers.ProfileHandler{Cfg: cfg}
	webauthnHandler := &handlers.WebAuthnHandler{Cfg: cfg}
	healthHandler := &handlers.HealthHandler{Cfg: cfg}
	inviteHandler := &handlers.InviteHandler{Cfg: cfg}

	// Public Routes
	e.GET("/", authHandler.Root)
	e.GET("/rauthvalidate", authHandler.Validate)
	e.GET("/_rauth/start", authHandler.SSOStart)
	e.GET(handlers.WAFChallengePath, authHandler.WAFChallenge)
	e.POST(handlers.WAFChallengePath, authHandler.WAFChallenge)
	// App hosts route only /_rauth/ to RAuth, so the challenge scripts live there.
	e.GET("/_rauth/challenge.js", embeddedScript("static/js/waf-challenge.js"))
	e.GET("/_rauth/pow-worker.js", embeddedScript("static/js/pow-worker.js"))
	e.GET("/_rauth/authorize", authHandler.SSOAuthorize)
	e.GET(handlers.WAFTrapPath+"*", authHandler.WAFTrap)
	e.GET("/robots.txt", handlers.RobotsTxt)
	e.GET("/_rauth/callback", authHandler.SSOCallback)
	e.GET("/_rauth/logout", authHandler.SSOLogoutPage)
	e.POST("/_rauth/logout", authHandler.SSOSignOut)
	e.GET("/rauthlogin", authHandler.Login)
	e.POST("/rauthlogin", authHandler.Login)
	e.POST("/verify-2fa", authHandler.Verify2FA)
	e.GET("/rauthsetup2fa", authHandler.Setup2FA)
	e.POST("/rauthsetup2fa", authHandler.CompleteSetup2FA)
	e.POST("/rauthsetup2fa/passkey/begin", authHandler.SetupPasskeyBegin)
	e.POST("/rauthsetup2fa/passkey/finish", authHandler.SetupPasskeyFinish)
	e.GET("/rauthredeem", inviteHandler.RedeemPage)
	e.POST("/rauthredeem", inviteHandler.Redeem)

	e.GET("/health", healthHandler.Check)
	e.GET("/stats", func(c *echo.Context) error { return c.Redirect(http.StatusTemporaryRedirect, "/rauthmgmt/stats") })

	// WebAuthn Public Login
	e.GET("/webauthn/login/begin", webauthnHandler.BeginLogin)
	e.POST("/webauthn/login/finish", webauthnHandler.FinishLogin)

	e.GET("/metrics", echo.WrapHandler(promhttp.Handler()), func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			if cfg.IsClientAllowed(c.RealIP(), c.Request().RemoteAddr, cfg.MetricsAllowedIPs) {
				return next(c)
			}
			slog.Warn("Metrics access denied", "ip", c.RealIP())
			return echo.NewHTTPError(http.StatusForbidden, "Access Denied")
		}
	})

	// Protected Routes
	protected := e.Group("")
	protected.Use(middleware.AuthMiddleware(cfg))

	// WebAuthn Protected Registration
	protected.POST("/webauthn/register/begin", webauthnHandler.BeginRegistration)
	protected.POST("/webauthn/register/finish", webauthnHandler.FinishRegistration)

	protected.POST("/logout", func(c *echo.Context) error {
		// Get token from context (set by AuthMiddleware)
		if token, ok := c.Get("token").(string); ok {
			if err := core.RevokeAuthSession(c.Request().Context(), token); err != nil {
				return echo.NewHTTPError(http.StatusServiceUnavailable, "Logout could not be completed; retry")
			}
		}

		cookie := &http.Cookie{
			Name:     cfg.SessionCookieName(),
			Value:    "",
			Path:     "/",
			Domain:   cfg.SessionCookieDomain(),
			Expires:  time.Unix(0, 0),
			MaxAge:   -1,
			HttpOnly: true,
			Secure:   true,
			SameSite: http.SameSiteLaxMode,
		}
		if cfg.SSOCanonicalOrigin != "" && len(cfg.CookieDomains) > 0 {
			c.SetCookie(&http.Cookie{
				Name: "X-rauth-authtoken", Value: "", Path: "/", Domain: cfg.CookieDomains[0],
				Expires: time.Unix(0, 0), MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
			})
		}
		c.SetCookie(cookie)
		return c.Redirect(http.StatusFound, "/rauthlogin")
	})

	// Profile Routes
	protected.GET("/rauthprofile", profileHandler.Show)
	protected.POST("/rauthprofile/password", profileHandler.ChangePassword)
	protected.POST("/rauthprofile/session/terminate", profileHandler.TerminateSession)
	protected.POST("/rauthprofile/session/terminate-others", profileHandler.TerminateAllOtherSessions)
	protected.POST("/rauthprofile/passkey/rename", profileHandler.RenamePasskey)
	protected.POST("/rauthprofile/passkey/revoke", profileHandler.RevokePasskey)
	protected.POST("/rauthprofile/disable-totp", profileHandler.DisableTOTP)
	protected.POST("/rauthprofile/login-notify", profileHandler.ToggleLoginNotify)
	protected.POST("/rauthprofile/recovery/generate", profileHandler.GenerateRecoveryCodes)
	protected.POST("/rauthprofile/trusted-device/revoke", profileHandler.RevokeTrustedDevice)

	if !worker {
		// Admin Routes
		admin := protected.Group("/rauthmgmt")
		admin.Use(middleware.AdminMiddleware)
		admin.GET("", adminHandler.Dashboard)
		if readStatus != nil {
			admin.GET("/policy-status", adminHandler.PolicyStatus)
		}
		admin.GET("/live-feed", adminHandler.LiveFeed)
		admin.GET("/stats", adminHandler.StatsPage)
		admin.GET("/stats/data", adminHandler.StatsData)
		admin.GET("/stats/history", adminHandler.StatsHistory)
		admin.GET("/stats/stream", adminHandler.StatsStream)
		admin.GET("/stats/diagnostics", adminHandler.StatsDiagnostics)
		admin.GET("/stats/operations", adminHandler.StatsOperations)
		admin.POST("/policy/preview", adminHandler.PreviewPolicy)
		admin.POST("/user/create", adminHandler.CreateUser)
		admin.POST("/user/delete", adminHandler.DeleteUser)
		admin.POST("/user/reset-2fa", adminHandler.ResetUser2FA)
		admin.POST("/user/remind-2fa", adminHandler.Remind2FA)
		admin.POST("/user/change-password", adminHandler.ChangeUserPassword)
		admin.POST("/user/update-email", adminHandler.UpdateUserEmail)
		admin.POST("/user/bulk", adminHandler.BulkUsers)
		admin.POST("/session/invalidate", adminHandler.InvalidateSession)
		admin.POST("/user/revoke-sessions", adminHandler.RevokeUserSessions)
		admin.POST("/invite/create", inviteHandler.Create)
		admin.POST("/bypass/unlock", adminHandler.UnlockBypass)
		admin.POST("/bypass/lock", adminHandler.LockBypass)
		admin.POST("/bypass/add", adminHandler.AddBypassRule)
		admin.POST("/bypass/update", adminHandler.UpdateBypassRule)
		admin.POST("/bypass/delete", adminHandler.DeleteBypassRule)
		admin.POST("/bypass/restore", adminHandler.RestoreBypassRule)
		admin.POST("/ip-feeds/add", adminHandler.AddIPFeed)
		admin.POST("/waf/settings", adminHandler.WAFSettings)
		admin.POST("/waf/rule", adminHandler.WAFRuleUpdate)
		admin.POST("/waf/rule/add", adminHandler.WAFRuleAdd)
		admin.POST("/waf/rule/delete", adminHandler.WAFRuleDelete)
		admin.POST("/waf/host", adminHandler.WAFHostSave)
		admin.POST("/waf/host/delete", adminHandler.WAFHostDelete)
		admin.POST("/waf/score", adminHandler.WAFScoreSave)
		admin.POST("/waf/unban", adminHandler.WAFUnban)
		admin.POST("/ip-feeds/update", adminHandler.UpdateIPFeed)
		admin.POST("/ip-feeds/delete", adminHandler.DeleteIPFeed)
		admin.POST("/ip-feeds/refresh", adminHandler.RefreshIPFeed)
	}
}

// bypassRefreshInterval bounds how long another instance keeps serving a rule
// set that an admin changed elsewhere.
const bypassRefreshInterval = 15 * time.Second

// auditPruneInterval is how often audit entries past AUDIT_RETENTION_DAYS are deleted.
const auditPruneInterval = 6 * time.Hour

// noDirListingFS hides directories from http.FileServer so /static/ and its
// subdirectories return 404 instead of an index of the embedded assets.
type noDirListingFS struct{ fs.FS }

func (n noDirListingFS) Open(name string) (fs.File, error) {
	f, err := n.FS.Open(name)
	if err != nil {
		return nil, err
	}
	if info, err := f.Stat(); err == nil && info.IsDir() {
		_ = f.Close()
		return nil, fs.ErrNotExist
	}
	return f, nil
}

// initializeSystem performs startup tasks and launches the background
// metrics/index synchronization loop. It returns a stop function that signals
// the background goroutine to exit and blocks until it has fully stopped — this
// lets callers (notably tests) tear down shared state without racing the loop.
func initializeSystem(cfg *core.Config) func() { return initializeSystemMode(cfg, false) }
func initializeSystemMode(cfg *core.Config, cluster bool) func() {
	// Backfill UIDs for legacy users so GetUser stays read-only at runtime.
	core.EnsureUserUIDs()
	// Encrypt TOTP secrets stored before at-rest encryption existed.
	core.MigratePlaintextTOTPSecrets()

	if cfg.InitialUser != "" && cfg.InitialPassword != "" {
		slog.Info("Checking initial user", "user", cfg.InitialUser)
		exists, err := core.UserExists(cfg.InitialUser)
		switch {
		case err != nil:
			slog.Error("Initial user check failed", "error", err)
		case exists:
			slog.Info("Initial user already exists")
		case core.ValidatePassword(cfg.InitialPassword, cfg) != nil:
			// The root admin enrolls TOTP on first login, so a weak bootstrap
			// password would let whoever guesses it first own the account.
			slog.Error("INITIAL_PASSWORD does not meet the password policy (see PWD_* settings); initial admin not created")
		default:
			if err := core.CreateUser(cfg.InitialUser, cfg.InitialPassword, cfg.InitialEmail, true, cfg.Initial2FASecret); err == nil {
				slog.Info("Initial admin user created")
			} else {
				slog.Error("Initial user creation failed", "error", err)
			}
		}
	}

	// Background metrics and index synchronization
	ctx, cancel := context.WithCancel(context.Background())

	// GeoIP updater; stops with the other background loops.
	if !cluster || cfg.MaxMindDBPath != "" {
		core.StartGeoUpdater(ctx, cfg)
	}

	// Cloudflare edge ranges: seeded from config, refreshed at boot and daily.
	if !cluster {
		core.StartCloudflareUpdater(ctx, cfg)
	} else {
		// Cluster config is frozen (no auto-update), but IsCloudflareIP and
		// WAFExempt must still use the configured list, not the built-in one.
		core.SetCloudflareRanges(cfg.CloudflareIPRanges)
	}

	// Auth bypass rules: read-only ones from AUTH_BYPASS_RULES plus UI-managed
	// ones from Postgres, refreshed so every instance sees admin changes.
	stopIPFeeds := core.StartIPFeedService(ctx, true)
	core.SetEnvBypassRules(cfg.AuthBypassRules)
	if !cluster {
		core.StartBypassRefresher(ctx, bypassRefreshInterval)
	} else {
		if err := core.ReloadBypassRules(); err != nil {
			slog.Error("Failed to load auth bypass rules", "error", err)
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		var lastPrune time.Time
		for {
			if err := core.CleanupAuthenticationState(ctx); err != nil && ctx.Err() == nil {
				slog.Error("Authentication state cleanup failed", "error", err)
			}
			count := core.SyncSessionIndexes()
			core.ActiveSessionsGauge.Set(float64(count))
			if time.Since(lastPrune) >= auditPruneInterval {
				core.PruneAuditLogs(cfg.AuditRetentionDays)
				core.PruneTrustedDevices()
				lastPrune = time.Now()
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()

	return func() {
		cancel()
		stopIPFeeds()
		<-done
	}
}

// reportTailscaleBypass logs the AUTH_BYPASS_TAILSCALE_IPS state at startup on
// every node role, so a rejected monitor address is visible in the logs.
func reportTailscaleBypass(cfg *core.Config) {
	valid, invalid := core.TailscaleBypassAddrs(cfg.AuthBypassTailscaleIPs)
	if len(invalid) > 0 {
		slog.Error("Ignoring invalid AUTH_BYPASS_TAILSCALE_IPS entries; only single Tailscale addresses are allowed", "entries", invalid)
	}
	if len(valid) == 0 {
		return
	}
	if !core.SingleAddressProxies(cfg.TrustedProxies) {
		slog.Error("AUTH_BYPASS_TAILSCALE_IPS is ignored because TRUSTED_PROXIES is not set or contains network ranges; list each proxy as a single address")
		return
	}
	slog.Warn("Tailscale source bypass is active; requests from these hosts skip authentication", "hosts", valid)
}

// CreateIPExtractor returns a function that extracts the real client IP from request headers.
//
// Forwarding headers are only honoured when the immediate peer (RemoteAddr) is a
// trusted proxy. Trusted proxies are configured explicitly via TRUSTED_PROXIES
// (IPs/CIDRs). When it is unset, a legacy "smart" mode treats any private or
// loopback peer (e.g. a Docker-network proxy) as trusted; that mode relies on the
// proxy overwriting X-Real-IP and should be replaced by an explicit list. The
// peer rule is cfg.IsTrustedProxyPeer, shared with bypass and request feeds.
func CreateIPExtractor(cfg *core.Config) echo.IPExtractor {
	explicit := len(cfg.TrustedProxies) > 0

	return func(req *http.Request) string {
		remoteHost, _, _ := net.SplitHostPort(req.RemoteAddr)
		if remoteHost == "" {
			remoteHost = req.RemoteAddr
		}
		peerTrusted := cfg.IsTrustedProxyPeer(remoteHost)

		// With an explicit proxy allowlist, a peer outside it can never choose
		// its own IP through headers, whatever the TRUST_* flags say.
		if explicit && !peerTrusted {
			return remoteHost
		}

		// Proxies such as HAProxy add their hop as a separate header line after
		// any line the client sent, so all lines are read as one chain.
		xff := strings.Join(req.Header.Values("X-Forwarded-For"), ",")

		// 1. Check Cloudflare (if explicitly trusted). CF-Connecting-IP is only
		// meaningful when the request really came through Cloudflare: the edge
		// must be either the direct peer or, behind a local proxy, the address
		// that proxy reports. Anyone reaching the origin directly could
		// otherwise forge the header. With TRUSTED_PROXIES set, X-Real-IP names
		// the edge only under TRUST_X_REAL_IP (not every proxy overwrites it);
		// otherwise the edge is the hop the proxy appended to X-Forwarded-For.
		// Cluster nodes sit behind the ingress relay, which always overwrites
		// X-Real-IP, and their profiles are built on that.
		if cfg.TrustCloudflareIP {
			edge := remoteHost
			if peerTrusted {
				if cfg.TrustXRealIP || !explicit || cfg.ClusterConfigFile != "" {
					if ip := net.ParseIP(strings.TrimSpace(req.Header.Get("X-Real-IP"))); ip != nil {
						edge = ip.String()
					}
				} else if hop := clientIPFromXFF(strings.Split(xff, ","), cfg.IsTrustedProxyPeer); hop != "" {
					edge = hop
				}
			}
			cloudflareEdge := core.IsCloudflareIP(edge)
			if cfg.ClusterConfigFile != "" {
				cloudflareEdge = cfg.IsIPAllowed(edge, cfg.CloudflareIPRanges)
			}
			if cloudflareEdge {
				if ip := net.ParseIP(strings.TrimSpace(req.Header.Get("CF-Connecting-IP"))); ip != nil {
					return ip.String()
				}
			}
		}

		// 2. Check X-Real-IP
		if ip := net.ParseIP(strings.TrimSpace(req.Header.Get("X-Real-IP"))); ip != nil {
			realIP := ip.String()
			// If explicitly trusted, return it regardless
			if cfg.TrustXRealIP {
				return realIP
			}
			// Legacy smart mode: accept only a public header IP from a private
			// peer. Any private host (not just the proxy) counts as a trusted
			// peer here, so accepting private values would let a LAN client claim
			// any private address. A private value falls through to the
			// proxy-appended X-Forwarded-For hop below. With TRUSTED_PROXIES set,
			// X-Real-IP is only used when TRUST_X_REAL_IP is enabled, since not
			// every proxy overwrites it.
			if !explicit && peerTrusted && !core.IsPrivateIP(realIP) {
				return realIP
			}
		}

		// 3. Check X-Forwarded-For
		if xff != "" && (cfg.TrustXForwardedFor || peerTrusted) {
			// In smart mode only the immediate peer is known to be a proxy, so
			// only the hop it appended (the rightmost) is trustworthy. Walking
			// further left past "private" hops would skip the real client's own
			// LAN address and return an entry the client wrote itself.
			walkTrust := cfg.IsTrustedProxyPeer
			if !explicit {
				walkTrust = func(string) bool { return false }
			}
			if ip := clientIPFromXFF(strings.Split(xff, ","), walkTrust); ip != "" {
				return ip
			}
		}

		return remoteHost
	}
}

// clientIPFromXFF walks an X-Forwarded-For chain right-to-left and returns the
// first hop that is not a trusted proxy. Proxies append to the header, so the
// leftmost entries are entirely client-controlled and are never preferred. If
// every hop is trusted (purely internal traffic), the rightmost valid entry is
// returned since it was written by the closest proxy.
func clientIPFromXFF(hops []string, isTrustedProxy func(string) bool) string {
	rightmost := ""
	for i := len(hops) - 1; i >= 0; i-- {
		ip := net.ParseIP(strings.TrimSpace(hops[i]))
		if ip == nil {
			continue
		}
		ipStr := ip.String()
		if rightmost == "" {
			rightmost = ipStr
		}
		if !isTrustedProxy(ipStr) {
			return ipStr
		}
	}
	return rightmost
}

// embeddedScript serves one embedded JavaScript file, read once at startup.
func embeddedScript(name string) echo.HandlerFunc {
	body, err := staticFS.ReadFile(name)
	if err != nil {
		panic("missing embedded script " + name)
	}
	return func(c *echo.Context) error {
		c.Response().Header().Set("Cache-Control", "public, max-age=3600")
		return c.Blob(http.StatusOK, "text/javascript; charset=utf-8", body)
	}
}
