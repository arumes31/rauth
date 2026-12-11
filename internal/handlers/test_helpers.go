package handlers

import (
	"io"
	"net/http/httptest"
	"net/url"
	"rauth/internal/core"
	"rauth/internal/pgtest"
	"strings"
	"sync"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/labstack/echo/v5"
	"github.com/redis/go-redis/v9"
	"golang.org/x/crypto/bcrypt"
)

var (
	globalTestMu    sync.Mutex
	sharedMiniredis *miniredis.Miniredis
)

func setupHandlersTest(t *testing.T) {
	globalTestMu.Lock()
	t.Cleanup(globalTestMu.Unlock)
	if sharedMiniredis == nil {
		// The cost-12 dummy hash makes brute-force tests (~130 failed logins)
		// exceed the 10m test timeout under -race; use MinCost in tests.
		cheapHash, err := bcrypt.GenerateFromPassword([]byte("test-dummy"), bcrypt.MinCost)
		if err != nil {
			t.Fatalf("failed to generate test dummy hash: %v", err)
		}
		dummyBcryptHash = func() string { return string(cheapHash) }
		s, err := miniredis.Run()
		if err != nil {
			t.Fatalf("failed to run miniredis: %v", err)
		}
		sharedMiniredis = s
	}

	// Use a fresh client per test: outage tests close core.TokenDB on
	// purpose, and a client shared across tests would stay closed for every
	// test that runs afterwards ("redis: client is closed").
	client := redis.NewClient(&redis.Options{Addr: sharedMiniredis.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	core.TokenDB = client
	core.RateLimitDB = client
	core.InviteDB = client

	// Clean slate for each test
	sharedMiniredis.FlushAll()
	core.PG = pgtest.Open(t, core.Migrate)
	pgtest.Reset(t, core.PG)
}

// withStepUp creates the acting administrator if needed and adds the password
// proof that credential-granting admin actions require. The handler's Config
// needs a non-zero RateLimitLoginFailUserMax.
func withStepUp(t *testing.T, f url.Values, admin string) {
	t.Helper()
	if exists, _ := core.UserExists(admin); !exists {
		if err := core.CreateUser(admin, "StepUpPass1!", "", true, ""); err != nil {
			t.Fatalf("create acting admin: %v", err)
		}
	}
	f.Set("current_password", "StepUpPass1!")
}

func createTestContext(e *echo.Echo, method, path string, f url.Values) (*echo.Context, *httptest.ResponseRecorder) {
	var body io.Reader
	if f != nil {
		body = strings.NewReader(f.Encode())
	}
	req := httptest.NewRequest(method, path, body)
	if f != nil {
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
		// Explicitly parse or set Form/PostForm for Echo
		req.Form = f
		req.PostForm = f
	}
	// Default RemoteAddr for testing
	req.RemoteAddr = "127.0.0.1:1234"

	// Since echo v4.16.3, RealIP ignores X-Real-IP unless an IPExtractor is
	// set. Production always installs one (CreateIPExtractor); here the
	// loopback peer above plays the trusted proxy, so tests can pick the
	// client address with X-Real-IP as before.
	if e.IPExtractor == nil {
		e.IPExtractor = echo.ExtractIPFromRealIPHeader()
	}

	rec := httptest.NewRecorder()
	return e.NewContext(req, rec), rec
}

type mockRenderer struct {
	LastData interface{}
}

func (r *mockRenderer) Render(c *echo.Context, w io.Writer, name string, data any) error {
	r.LastData = data
	return nil
}

// mustGen returns the user's current auth generation.
func mustGen(t *testing.T, username string) string {
	t.Helper()
	gen, err := core.AuthGeneration(username)
	if err != nil {
		t.Fatalf("auth generation of %s: %v", username, err)
	}
	return gen
}

// seedAccount creates a minimal user record so sessions issued for username
// pass core.SessionAuthorization (which rejects sessions of non-existent accounts).
func seedAccount(t *testing.T, username string) {
	t.Helper()
	if err := core.PutUser(core.User{Username: username}); err != nil {
		t.Fatalf("seed account %s: %v", username, err)
	}
}
