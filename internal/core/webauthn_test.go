package core

import (
	"encoding/json"
	"fmt"
	"math"
	"testing"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCompareStoredCredentials(t *testing.T) {
	tests := []struct {
		name string
		a    StoredCredential
		b    StoredCredential
		want int
	}{
		{
			name: "older credential first",
			a:    StoredCredential{CreatedAt: 10},
			b:    StoredCredential{CreatedAt: 20},
			want: -1,
		},
		{
			name: "timestamp comparison does not overflow",
			a:    StoredCredential{CreatedAt: math.MinInt64},
			b:    StoredCredential{CreatedAt: math.MaxInt64},
			want: -1,
		},
		{
			name: "newer credential last",
			a:    StoredCredential{CreatedAt: 20},
			b:    StoredCredential{CreatedAt: 10},
			want: 1,
		},
		{
			name: "identifier breaks timestamp tie",
			a:    StoredCredential{Credential: webauthn.Credential{ID: []byte{0x01, 0xff}}, CreatedAt: 10},
			b:    StoredCredential{Credential: webauthn.Credential{ID: []byte{0x02, 0x00}}, CreatedAt: 10},
			want: -1,
		},
		{
			name: "equal credentials",
			a:    StoredCredential{Credential: webauthn.Credential{ID: []byte("same")}, CreatedAt: 10},
			b:    StoredCredential{Credential: webauthn.Credential{ID: []byte("same")}, CreatedAt: 10},
			want: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, compareStoredCredentials(tt.a, tt.b))
		})
	}
}

func TestInitWebAuthn(t *testing.T) {
	tests := []struct {
		name            string
		cfg             *Config
		expectedOrigins []string
	}{
		{
			name: "Default origins from CookieDomains",
			cfg: &Config{
				CookieDomains: []string{"example.com"},
				AllowedHosts:  []string{"auth.example.com"},
				PublicURL:     "https://auth.example.com",
			},
			expectedOrigins: []string{
				"https://example.com",
				"http://example.com",
				"https://example.com:5980",
				"http://example.com:5980",
				"https://auth.example.com",
				"http://auth.example.com",
				"https://auth.example.com:5980",
				"http://auth.example.com:5980",
			},
		},
		{
			name: "Normalization of origins",
			cfg: &Config{
				CookieDomains:   []string{"example.com"},
				WebAuthnOrigins: []string{"https://domain.com/", "domain2.com", "  domain3.com  "},
			},
			expectedOrigins: []string{
				"https://domain.com",
				"https://domain2.com",
				"http://domain2.com",
				"https://domain3.com",
				"http://domain3.com",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := InitWebAuthn(tt.cfg)
			assert.NoError(t, err)
			assert.NotNil(t, WebAuthnInstance)
		})
	}
}

func TestInitWebAuthnRPID(t *testing.T) {
	assert.Error(t, InitWebAuthn(&Config{}))

	require.NoError(t, InitWebAuthn(&Config{CookieDomains: []string{".Example.COM"}, PublicURL: "https://auth.example.com"}))
	assert.Equal(t, "example.com", WebAuthnInstance.Config.RPID)
	assert.NotContains(t, WebAuthnInstance.Config.RPOrigins, "http://localhost")

	require.NoError(t, InitWebAuthn(&Config{CookieDomains: []string{"localhost"}, PublicURL: "http://localhost:5980"}))
	assert.Contains(t, WebAuthnInstance.Config.RPOrigins, "http://localhost")
}

// The RP ID is the cookie domain, so an accepted origin on a protected app
// could obtain a passkey assertion that logs in to RAuth itself.
func TestInitWebAuthnDefaultOriginsExcludeProtectedApps(t *testing.T) {
	require.NoError(t, InitWebAuthn(&Config{
		CookieDomains: []string{"example.com"},
		AllowedHosts:  []string{"auth.example.com", "app.example.com"},
		PublicURL:     "https://auth.example.com/",
	}))
	origins := WebAuthnInstance.Config.RPOrigins
	assert.Contains(t, origins, "https://auth.example.com")
	assert.NotContains(t, origins, "https://app.example.com")
	assert.NotContains(t, origins, "https://example.com")
}

func TestWebAuthnCredentialManagement(t *testing.T) {
	setupPG(t)

	username := "testuser"
	require.NoError(t, PutUser(User{Username: username}))
	c1 := &webauthn.Credential{ID: []byte("id1"), Authenticator: webauthn.Authenticator{SignCount: 1}}
	c2 := &webauthn.Credential{ID: []byte("id2"), Authenticator: webauthn.Authenticator{SignCount: 2}}

	assert.NoError(t, SaveWebAuthnCredential(username, c1, currentGen(t, username)))
	assert.NoError(t, SaveWebAuthnCredential(username, c2, currentGen(t, username)))

	creds := GetWebAuthnCredentials(username)
	assert.Equal(t, 2, len(creds))

	// Test Nickname Update
	id1Hex := fmt.Sprintf("%x", c1.ID)
	err := UpdateWebAuthnNickname(username, id1Hex, "New Nickname")
	assert.NoError(t, err)
	stored := GetStoredCredentials(username)
	found := false
	for _, sc := range stored {
		if fmt.Sprintf("%x", sc.ID) == id1Hex {
			assert.Equal(t, "New Nickname", sc.Nickname)
			found = true
		}
	}
	assert.True(t, found)

	// Test Last Used Update
	assert.NoError(t, UpdateWebAuthnLastUsed(username, c2.ID))
	stored = GetStoredCredentials(username)
	for _, sc := range stored {
		if fmt.Sprintf("%x", sc.ID) == fmt.Sprintf("%x", c2.ID) {
			assert.NotZero(t, sc.LastUsed)
		}
	}

	// Test Credential Update
	c2Updated := *c2
	c2Updated.Authenticator.SignCount = 100
	assert.NoError(t, UpdateWebAuthnCredential(username, &c2Updated))
	creds = GetWebAuthnCredentials(username)
	found = false
	for _, c := range creds {
		if string(c.ID) == string(c2.ID) {
			assert.Equal(t, uint32(100), c.Authenticator.SignCount)
			found = true
		}
	}
	assert.True(t, found)

	// Test Deletion
	err = DeleteWebAuthnCredential(username, id1Hex)
	assert.NoError(t, err)
	creds = GetWebAuthnCredentials(username)
	assert.Equal(t, 1, len(creds))
	assert.Equal(t, string(c2.ID), string(creds[0].ID))
}

func TestWebAuthnUserInterface(t *testing.T) {
	u := &WebAuthnUser{
		ID:          []byte("123"),
		DisplayName: "Test User",
		Credentials: []webauthn.Credential{},
	}

	require.Equal(t, []byte("123"), u.WebAuthnID())
	require.Equal(t, "Test User", u.WebAuthnName())
	require.Equal(t, "Test User", u.WebAuthnDisplayName())
	require.Equal(t, "", u.WebAuthnIcon())
	require.Equal(t, []webauthn.Credential{}, u.WebAuthnCredentials())

	// Nil receiver tests
	var nilUser *WebAuthnUser
	require.Nil(t, nilUser.WebAuthnID())
	require.Equal(t, "", nilUser.WebAuthnName())
}

func TestNewWebAuthnUser(t *testing.T) {
	setupPG(t)

	user := User{
		UID:      "123",
		Username: "testuser",
	}

	wu := NewWebAuthnUser(user)
	require.NotNil(t, wu)
	require.Equal(t, []byte("123"), wu.ID)
	require.Equal(t, "testuser", wu.DisplayName)
}

func TestUpdateWebAuthnSignCount(t *testing.T) {
	setupPG(t)
	require.NoError(t, PutUser(User{Username: "testuser"}))

	cred := webauthn.Credential{
		ID: []byte("cred1"),
		Authenticator: webauthn.Authenticator{
			SignCount: 10,
		},
	}
	require.NoError(t, SaveWebAuthnCredential("testuser", &cred, currentGen(t, "testuser")))

	require.NoError(t, UpdateWebAuthnSignCount("testuser", []byte("cred1"), 20, true))

	var raw []byte
	require.NoError(t, PG.QueryRow(Ctx, "SELECT data FROM webauthn_credentials WHERE username = 'testuser' AND cred_id = '6372656431'").Scan(&raw))
	var updated StoredCredential
	require.NoError(t, json.Unmarshal(raw, &updated))
	require.Equal(t, uint32(20), updated.Authenticator.SignCount)
	require.True(t, updated.Flags.BackupState)

	// Unknown credentials and missing keys
	require.Error(t, UpdateWebAuthnSignCount("testuser", []byte("nope"), 1, false))
	require.Nil(t, GetStoredCredentials("nonexistent"))
}

func TestStoredCredential_UnmarshalJSON(t *testing.T) {
	tests := []struct {
		name    string
		json    string
		wantErr bool
		check   func(t *testing.T, cred *StoredCredential)
	}{
		{
			name:    "Valid JSON with all fields",
			json:    `{"id":"dGVzdA==","nickname":"My Key","created_at":1234567890,"last_used":1234567899,"authenticator":{"signCount":42}}`,
			wantErr: false,
			check: func(t *testing.T, cred *StoredCredential) {
				require.NotNil(t, cred)
				assert.Equal(t, "My Key", cred.Nickname)
				assert.Equal(t, int64(1234567890), cred.CreatedAt)
				assert.Equal(t, int64(1234567899), cred.LastUsed)
				assert.Equal(t, []byte("test"), cred.ID)
				assert.Equal(t, uint32(42), cred.Authenticator.SignCount)
			},
		},
		{
			name:    "Invalid JSON syntax",
			json:    `{"id":"dGVzdA==","nickname":"My Key",`, // Truncated JSON
			wantErr: true,
		},
		{
			name:    "Invalid type for integer field",
			json:    `{"nickname":"My Key","created_at":"not_a_number"}`,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var cred StoredCredential
			err := json.Unmarshal([]byte(tt.json), &cred)

			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
				if tt.check != nil {
					tt.check(t, &cred)
				}
			}
		})
	}
}

func TestNormalizeWebAuthnOrigin(t *testing.T) {
	for raw, want := range map[string]string{"HTTPS://AUTH.example.com/": "https://auth.example.com", "auth.example.com": "https://auth.example.com", "http://localhost:5980": "http://localhost:5980", " ": ""} {
		if got := normalizeWebAuthnOrigin(raw); got != want {
			t.Errorf("normalizeWebAuthnOrigin(%q) = %q, want %q", raw, got, want)
		}
	}
}
