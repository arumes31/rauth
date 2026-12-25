package main

import (
	"bytes"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"rauth/internal/core"
	"rauth/internal/handlers"
	"rauth/internal/pgtest"
	"regexp"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/labstack/echo/v5"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseLogLevel(t *testing.T) {
	cases := map[string]slog.Level{
		"debug":   slog.LevelDebug,
		"DEBUG":   slog.LevelDebug,
		"warn":    slog.LevelWarn,
		"warning": slog.LevelWarn,
		"error":   slog.LevelError,
		"info":    slog.LevelInfo,
		"":        slog.LevelInfo,
		"unknown": slog.LevelInfo,
		"  warn ": slog.LevelWarn,
	}
	for in, want := range cases {
		assert.Equal(t, want, parseLogLevel(in), "parseLogLevel(%q)", in)
	}
}

func TestTemplateRenderer_Render(t *testing.T) {
	tr := &TemplateRenderer{
		templates: template.Must(template.New("t.html").Parse("hello {{.}}")),
	}
	var buf bytes.Buffer
	err := tr.Render(nil, &buf, "t.html", "world")
	require.NoError(t, err)
	assert.Equal(t, "hello world", buf.String())
}

func TestSetupRenderer(t *testing.T) {
	e := echo.New()
	setupRenderer(e)
	assert.NotNil(t, e.Renderer)
}

func TestManagementDeletionControls(t *testing.T) {
	for _, actor := range []string{"operator", "owner"} {
		t.Run(actor, func(t *testing.T) {
			e := echo.New()
			setupRenderer(e)
			var page bytes.Buffer
			err := e.Renderer.Render(nil, &page, "management.html", map[string]interface{}{
				"username":  actor,
				"root_user": "owner",
				"csrf":      "test-csrf",
				"users": []handlers.AdminUserView{
					{Username: "owner", IsAdmin: "1", Has2FA: true},
					{Username: "operator", IsAdmin: "1"},
					{Username: "peeradmin", IsAdmin: "1"},
					{Username: "member", IsAdmin: "0"},
				},
				"stats":        handlers.AdminStats{Users: 4, Admins: 3, With2FA: 1},
				"sessions":     []map[string]string{},
				"logs":         []core.AuditLog{},
				"bypass_rules": []handlers.BypassRuleView{},
			})
			require.NoError(t, err)
			body := page.String()
			assert.Contains(t, body, "Root Administrator")
			assert.NotContains(t, body, `name="username" value="owner"`)
			assert.NotContains(t, body, `name="username" value="`+actor+`"`)
			assert.Contains(t, body, `name="username" value="peeradmin"`)
			assert.Contains(t, body, `name="username" value="member"`)
		})
	}
}

// The profile page gets createdAt as int64 (users.created_at); 0 means unknown.
func TestProfileRendersCreatedAt(t *testing.T) {
	for _, createdAt := range []int64{0, 1700000000} {
		e := echo.New()
		setupRenderer(e)
		var page bytes.Buffer
		err := e.Renderer.Render(nil, &page, "profile.html", map[string]interface{}{
			"username":      "alice",
			"groups":        "default",
			"createdAt":     createdAt,
			"sessions":      []map[string]string{{"token": "t", "is_current": "1", "created_at": "1700000000", "ttl": "60"}},
			"logs":          []core.AuditLog{{Timestamp: 1700000000, Action: "LOGIN", Username: "alice"}},
			"unusual":       []bool{false},
			"securityScore": 0,
			"passkeys":      []core.StoredCredential{},
			"csrf":          "test-csrf",
		})
		require.NoError(t, err)
		if createdAt == 0 {
			assert.NotContains(t, page.String(), "Member since")
		} else {
			assert.Contains(t, page.String(), `Member since <time data-ts="1700000000">`)
		}
	}
}

func TestSetupMiddleware(t *testing.T) {
	e := echo.New()
	// Should register middleware and error/not-found handlers without panicking.
	setupMiddleware(e, &core.Config{})
	assert.NotNil(t, e.HTTPErrorHandler)
}

func TestErrorHandlerJSONForFetchClients(t *testing.T) {
	e := echo.New()
	setupRenderer(e)
	setupErrorHandlers(e, &core.Config{})
	e.POST("/rauthprofile/password", func(c *echo.Context) error {
		return echo.NewHTTPError(http.StatusBadRequest, "Current password incorrect")
	})

	req := httptest.NewRequest(http.MethodPost, "/rauthprofile/password", nil)
	req.Header.Set("Accept", "application/json")
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Header().Get("Content-Type"), "application/json")
	assert.JSONEq(t, `{"error":"Current password incorrect","code":400}`, rec.Body.String())

	// Browsers navigating normally still get the HTML error page.
	req = httptest.NewRequest(http.MethodPost, "/rauthprofile/password", nil)
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	rec = httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	assert.Contains(t, rec.Header().Get("Content-Type"), "text/html")
}

func TestSetupSecurityMiddlewareIncludesTrustedFormActions(t *testing.T) {
	e := echo.New()
	cfg := &core.Config{
		AllowedHosts:  []string{"service.example.net"},
		CookieDomains: []string{"example.com"},
	}
	setupSecurityMiddleware(e, cfg)
	e.GET("/", func(c *echo.Context) error {
		return c.NoContent(http.StatusNoContent)
	})

	recorder := httptest.NewRecorder()
	e.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))

	policy := recorder.Header().Get("Content-Security-Policy")
	assert.Contains(t, policy, "form-action 'self' https://service.example.net https://example.com https://*.example.com;")
	assert.Contains(t, policy, "script-src 'self';", "inline scripts must stay forbidden")
}

// The CSP forbids inline scripts, so a template that adds one would silently
// break its page; inline handlers and scripts belong in static/js.
func TestTemplatesHaveNoInlineScripts(t *testing.T) {
	inline := regexp.MustCompile(`(?i)<script(\s[^>]*)?>|\son[a-z]+\s*=\s*["']|javascript:`)
	err := filepath.WalkDir("../../templates", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		for _, m := range inline.FindAllString(string(raw), -1) {
			if strings.HasPrefix(strings.ToLower(m), "<script") && strings.Contains(m, "src=") {
				continue
			}
			t.Errorf("%s: inline script %q", path, m)
		}
		return nil
	})
	require.NoError(t, err)
}

func TestSetupRoutes(t *testing.T) {
	e := echo.New()
	cfg := &core.Config{
		CookieDomains:     []string{"example.com"},
		MetricsAllowedIPs: []string{"127.0.0.1"},
	}
	setupRoutes(e, cfg)

	routes := e.Router().Routes()
	require.NotEmpty(t, routes)

	paths := make(map[string]bool)
	for _, r := range routes {
		paths[r.Method+" "+r.Path] = true
	}
	assert.True(t, paths["GET /rauthlogin"], "login route registered")
	assert.True(t, paths["POST /rauthlogin"], "login POST route registered")
	assert.True(t, paths["GET /rauthvalidate"], "validate route registered")
	assert.True(t, paths["GET /health"], "health route registered")
	assert.True(t, paths["GET /rauthmgmt/live-feed"], "admin live-feed route registered")
	assert.True(t, paths["POST /rauthmgmt/user/create"], "admin create-user route registered")
}

func TestInitializeSystem(t *testing.T) {
	origTokenDB := core.TokenDB
	origPG := core.PG
	defer func() {
		core.TokenDB = origTokenDB
		core.PG = origPG
	}()

	s := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: s.Addr()})
	core.TokenDB = client
	core.PG = pgtest.Open(t, core.Migrate)
	pgtest.Reset(t, core.PG)

	tmpDir := t.TempDir()
	cfg := &core.Config{
		// Point at a non-existent DB with no MaxMind creds so the initial download
		// fails fast (no network) rather than hanging.
		MaxMindDBPath:    filepath.Join(tmpDir, "GeoLite2-Country.mmdb"),
		InitialUser:      "bootadmin",
		InitialPassword:  "BootStrap123!",
		InitialEmail:     "boot@example.com",
		Initial2FASecret: "",
	}

	// Stop the background sync loop before the deferred cleanup restores the
	// shared DB globals, otherwise the loop would race the writes above.
	stopSync := initializeSystem(cfg)
	defer stopSync()

	// The initial admin user should have been created.
	exists, err := core.UserExists("bootadmin")
	require.NoError(t, err)
	assert.True(t, exists)
}

func TestCreateIPExtractor(t *testing.T) {
	tests := []struct {
		name       string
		cfg        *core.Config
		headers    map[string]string
		remoteAddr string
		expectedIP string
	}{
		{
			name:       "Basic RemoteAddr",
			cfg:        &core.Config{},
			headers:    nil,
			remoteAddr: "192.168.1.10:12345",
			expectedIP: "192.168.1.10",
		},
		{
			name: "TrustCloudflareIP",
			cfg: &core.Config{
				TrustCloudflareIP:  true,
				CloudflareIPRanges: core.DefaultCloudflareIPRanges,
			},
			headers: map[string]string{
				"CF-Connecting-IP": "203.0.113.1",
				"X-Real-IP":        "104.16.0.1", // the proxy saw a Cloudflare edge
			},
			remoteAddr: "192.168.1.10:12345",
			expectedIP: "203.0.113.1",
		},
		{
			// Same peer rule as IsTrustedProxyPeer: link-local is not a proxy.
			name:       "Link-local peer cannot pick its IP in smart mode",
			cfg:        &core.Config{},
			headers:    map[string]string{"X-Real-IP": "198.51.100.7"},
			remoteAddr: "169.254.10.20:12345",
			expectedIP: "169.254.10.20",
		},
		{
			name: "TrustXRealIP explicitly trusted proxy",
			cfg: &core.Config{
				TrustXRealIP: true,
			},
			headers: map[string]string{
				"X-Real-IP": "198.51.100.1",
			},
			remoteAddr: "192.168.1.10:12345",
			expectedIP: "198.51.100.1",
		},
		{
			name: "X-Real-IP smart mode",
			cfg:  &core.Config{}, // Not explicitly trusted, relying on private remoteHost
			headers: map[string]string{
				"X-Real-IP": "198.51.100.1",
			},
			remoteAddr: "10.0.0.5:12345", // Private IP
			expectedIP: "198.51.100.1",
		},
		{
			name: "X-Forwarded-For trusted proxy",
			cfg: &core.Config{
				TrustXForwardedFor: true,
			},
			headers: map[string]string{
				"X-Forwarded-For": "203.0.113.5, 198.51.100.2",
			},
			remoteAddr: "192.168.1.10:12345",
			// Proxies append to XFF, so the rightmost untrusted hop is the
			// client; the leftmost entry is client-controlled.
			expectedIP: "198.51.100.2",
		},
		{
			name: "X-Forwarded-For ignores spoofed leftmost entry",
			cfg: &core.Config{
				TrustXForwardedFor: true,
			},
			headers: map[string]string{
				"X-Forwarded-For": "1.2.3.4, 203.0.113.7",
			},
			remoteAddr: "203.0.113.200:12345",
			expectedIP: "203.0.113.7",
		},
		{
			name: "X-Forwarded-For skips trusted proxies right-to-left",
			cfg: &core.Config{
				TrustedProxies: []string{"10.0.0.0/8"},
			},
			headers: map[string]string{
				"X-Forwarded-For": "1.2.3.4, 203.0.113.9, 10.1.1.1",
			},
			remoteAddr: "10.0.0.5:12345",
			expectedIP: "203.0.113.9",
		},
		{
			name: "X-Forwarded-For all-private chain returns rightmost hop",
			cfg:  &core.Config{},
			headers: map[string]string{
				"X-Forwarded-For": "10.9.9.9, 192.168.1.50",
			},
			remoteAddr: "172.18.0.2:12345",
			expectedIP: "192.168.1.50",
		},
		{
			name: "TrustedProxies: headers from untrusted private peer are ignored",
			cfg: &core.Config{
				TrustedProxies: []string{"172.18.0.2"},
				TrustXRealIP:   true,
			},
			headers: map[string]string{
				"X-Real-IP":       "198.51.100.1",
				"X-Forwarded-For": "198.51.100.1",
			},
			remoteAddr: "172.18.0.3:12345",
			expectedIP: "172.18.0.3",
		},
		{
			name: "TrustedProxies: X-Real-IP from trusted proxy is honoured with TRUST_X_REAL_IP",
			cfg: &core.Config{
				TrustedProxies: []string{"172.18.0.2"},
				TrustXRealIP:   true,
			},
			headers: map[string]string{
				"X-Real-IP": "192.168.1.77",
			},
			remoteAddr: "172.18.0.2:12345",
			expectedIP: "192.168.1.77",
		},
		{
			name: "TrustedProxies: X-Real-IP ignored without TRUST_X_REAL_IP, XFF used",
			cfg: &core.Config{
				TrustedProxies: []string{"172.18.0.2"},
			},
			headers: map[string]string{
				"X-Real-IP":       "1.2.3.4",
				"X-Forwarded-For": "1.2.3.4, 198.51.100.8",
			},
			remoteAddr: "172.18.0.2:12345",
			expectedIP: "198.51.100.8",
		},
		{
			name: "Smart mode: headers from public peer are ignored",
			cfg:  &core.Config{},
			headers: map[string]string{
				"X-Real-IP":       "198.51.100.1",
				"X-Forwarded-For": "198.51.100.1",
			},
			remoteAddr: "203.0.113.50:12345",
			expectedIP: "203.0.113.50",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			extractor := CreateIPExtractor(tt.cfg)
			req, _ := http.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tt.remoteAddr
			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}
			ip := extractor(req)
			assert.Equal(t, tt.expectedIP, ip)
		})
	}
}

func TestMainFailFast(t *testing.T) {
	if os.Getenv("RAUTH_RUN_MAIN_TEST") == "1" {
		main()
		return
	}

	tests := []struct {
		name        string
		environment map[string]string
		wantLog     string
	}{
		{
			name: "server secret is too short",
			environment: map[string]string{
				"SERVER_SECRET": "short",
				"COOKIE_DOMAIN": "example.com",
			},
			wantLog: "must be at least 16 characters",
		},
		{
			name: "cookie domain is empty",
			environment: map[string]string{
				"SERVER_SECRET": "0123456789abcdef",
				"COOKIE_DOMAIN": "",
			},
			wantLog: "COOKIE_DOMAIN must contain at least one domain",
		},
		{
			name: "redis is unavailable",
			environment: map[string]string{
				"SERVER_SECRET": "0123456789abcdef",
				"COOKIE_DOMAIN": "example.com",
				"REDIS_HOST":    "127.0.0.1",
				"REDIS_PORT":    "0",
			},
			wantLog: "Authentication authority initialization failed",
		},
		{
			name:        "SQL authority rejects unverified database TLS",
			environment: map[string]string{"SERVER_SECRET": "0123456789abcdef", "COOKIE_DOMAIN": "example.com", "AUTH_STATE_MODE": "postgres", "DATABASE_URL": "postgres://127.0.0.1:1/test?sslmode=disable"},
			wantLog:     "SQL authentication requires PostgreSQL TLS hostname verification",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.name == "redis is unavailable" {
				pool := pgtest.Open(t, core.Migrate)
				var schema string
				require.NoError(t, pool.QueryRow(t.Context(), "SELECT current_schema()").Scan(&schema))
				database, err := url.Parse(os.Getenv(pgtest.EnvURL))
				require.NoError(t, err)
				query := database.Query()
				query.Set("search_path", schema)
				database.RawQuery = query.Encode()
				tt.environment["DATABASE_URL"] = database.String()
				tt.environment["AUTH_STATE_MODE"] = "redis"
			}
			tt.environment["RAUTH_RUN_MAIN_TEST"] = "1"
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestMainFailFast$")
			cmd.Env = environmentWithOverrides(tt.environment)

			output, err := cmd.CombinedOutput()
			require.Error(t, err)

			var exitError *exec.ExitError
			require.ErrorAs(t, err, &exitError)
			assert.Equal(t, 1, exitError.ExitCode())
			assert.Contains(t, string(output), tt.wantLog)
		})
	}
}

func environmentWithOverrides(overrides map[string]string) []string {
	overriddenNames := make(map[string]struct{}, len(overrides))
	for name := range overrides {
		overriddenNames[strings.ToUpper(name)] = struct{}{}
	}

	environment := make([]string, 0, len(os.Environ())+len(overrides))
	for _, entry := range os.Environ() {
		name, _, found := strings.Cut(entry, "=")
		if found {
			if _, overridden := overriddenNames[strings.ToUpper(name)]; overridden {
				continue
			}
		}
		environment = append(environment, entry)
	}
	for name, value := range overrides {
		environment = append(environment, name+"="+value)
	}
	return environment
}

func TestStatsPageRendersLocallyAndStatsAliasContainsNoData(t *testing.T) {
	e := echo.New()
	setupRenderer(e)
	var page bytes.Buffer
	require.NoError(t, e.Renderer.Render(nil, &page, "stats.html", map[string]any{"username": "<operator>", "root_user": "owner", "csrf": "token", "users": []any{}, "sessions": []any{}, "bypass_rules": []any{}, "ip_feeds": []any{}, "stats_page": true}))
	html := page.String()
	require.Contains(t, html, "/static/js/stats.js")
	require.Contains(t, html, "Registered metric diagnostics")
	require.Contains(t, html, "&lt;operator&gt;")
	require.NotContains(t, html, "<operator>")
	require.NotContains(t, html, "https://")
	setupRoutes(e, &core.Config{})
	req := httptest.NewRequest(http.MethodGet, "/stats", nil)
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	require.Equal(t, http.StatusTemporaryRedirect, rec.Code)
	require.Equal(t, "/rauthmgmt/stats", rec.Header().Get("Location"))
	require.NotContains(t, rec.Body.String(), "active_sessions")
}
