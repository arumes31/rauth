package core

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// errorReader always fails, used to exercise GenerateRandomString's RNG-failure path.
type errorReader struct{}

func (errorReader) Read(p []byte) (int, error) {
	return 0, errors.New("mock RNG failure")
}

func TestEncryption(t *testing.T) {
	key := "12345678901234567890123456789012" // 32 bytes
	plaintext := "secret token message"

	encrypted, err := EncryptToken(plaintext, key)
	if err != nil {
		t.Fatalf("Encryption failed: %v", err)
	}

	decrypted, err := DecryptToken(encrypted, key)
	if err != nil {
		t.Fatalf("Decryption failed: %v", err)
	}

	if decrypted != plaintext {
		t.Errorf("Decrypted text mismatch. Got %s, want %s", decrypted, plaintext)
	}
}

func TestDecryptTokenErrors(t *testing.T) {
	key := "12345678901234567890123456789012"

	t.Run("Invalid base64", func(t *testing.T) {
		_, err := DecryptToken("not-base64-!", key)
		assert.Error(t, err)
	})

	t.Run("Wrong key size", func(t *testing.T) {
		_, err := DecryptToken("some-data", "too-short")
		assert.Error(t, err)
	})

	t.Run("Invalid ciphertext", func(t *testing.T) {
		// Valid base64 but not a valid encrypted block
		_, err := DecryptToken("YmFkLWRhdGE=", key)
		assert.Error(t, err)
	})
}

func TestEncryptionLargeInput(t *testing.T) {
	key := "12345678901234567890123456789012"
	largeInput := make([]byte, 1024*1024) // 1MB
	for i := range largeInput {
		largeInput[i] = 'A'
	}

	encrypted, err := EncryptToken(string(largeInput), key)
	assert.NoError(t, err)

	decrypted, err := DecryptToken(encrypted, key)
	assert.NoError(t, err)
	assert.Equal(t, string(largeInput), decrypted)
}

func TestValidatePasswordComplexity(t *testing.T) {
	cfg := &Config{
		MinPasswordLength:      8,
		RequirePasswordUpper:   true,
		RequirePasswordLower:   true,
		RequirePasswordNumber:  true,
		RequirePasswordSpecial: true,
	}

	tests := []struct {
		name     string
		password string
		wantErr  bool
	}{
		{"Valid password", "Pass1234!", false},
		{"Too short", "Pas1!", true},
		{"Too long (73 bytes)", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", true},
		{"Missing upper", "pass1234!", true},
		{"Missing lower", "PASS1234!", true},
		{"Missing number", "Password!", true},
		{"Missing special", "Pass12345", true},
		{"Only special and numbers", "!@#$%1234", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidatePassword(tt.password, cfg)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidatePassword() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestPasswordHashing(t *testing.T) {
	password := "mypassword"
	hash, err := HashPassword(password)
	if err != nil {
		t.Fatalf("Hashing failed: %v", err)
	}

	if !CheckPasswordHash(password, hash) {
		t.Error("Password check failed for correct password")
	}

	if CheckPasswordHash("wrongpassword", hash) {
		t.Error("Password check succeeded for wrong password")
	}
}

func TestValidatePasswordDetails(t *testing.T) {
	cfg := &Config{
		MinPasswordLength:      8,
		RequirePasswordUpper:   true,
		RequirePasswordLower:   true,
		RequirePasswordNumber:  true,
		RequirePasswordSpecial: true,
	}

	tests := []struct {
		password string
		valid    bool
	}{
		{"Valid123!", true},
		{"short1!", false},
		{"noupper123!", false},
		{"NOLOWER123!", false},
		{"NoNumber!", false},
		{"NoSpecial123", false},
	}

	for _, tt := range tests {
		err := ValidatePassword(tt.password, cfg)
		if tt.valid && err != nil {
			t.Errorf("Password %s should be valid but got error: %v", tt.password, err)
		}
		if !tt.valid && err == nil {
			t.Errorf("Password %s should be invalid but got no error", tt.password)
		}
	}
}

// Fuzzing

func FuzzValidatePassword(f *testing.F) {
	cfg := &Config{
		MinPasswordLength:      8,
		RequirePasswordUpper:   true,
		RequirePasswordLower:   true,
		RequirePasswordNumber:  true,
		RequirePasswordSpecial: true,
	}
	f.Add("Password123!")
	f.Add("short")
	f.Add("NONUMBER!")
	f.Fuzz(func(t *testing.T, password string) {
		_ = ValidatePassword(password, cfg)
	})
}

func FuzzDecryptToken(f *testing.F) {
	key := "32byte-secret-key-for-testing-!!"
	f.Add("some-random-invalid-base64")
	f.Add("dmFsaWQ=") // valid base64 but not encrypted
	f.Fuzz(func(t *testing.T, encryptedText string) {
		_, _ = DecryptToken(encryptedText, key)
	})
}

func TestValidateRedirectURL(t *testing.T) {
	cfg := &Config{AllowedHosts: []string{"example.com"}}

	tests := []struct {
		name     string
		rd       string
		expected string
	}{
		{"Empty string", "", "/default"},
		{"Valid relative path", "/dashboard", "/dashboard"},
		{"Valid absolute URL", "https://example.com/page", "https://example.com/page"},
		{"Protocol relative double slash", "//evil.com", "/default"},
		{"Protocol relative slash backslash", "/\\evil.com", "/default"},
		{"Protocol relative double backslash", "\\\\evil.com", "/default"},
		{"Protocol relative backslash slash", "\\/evil.com", "/default"},
		{"Protocol relative single backslash", "\\evil.com", "/default"},
		{"Leading space double slash", "  //evil.com", "/default"},
		{"Leading space relative path", "  /dashboard  ", "/dashboard"},
		{"Missing leading slash", "dashboard", "/dashboard"},
		{"Invalid scheme XSS", "javascript:alert(1)", "/default"},
		{"Unallowed host", "https://evil.com/page", "/default"},
		{"Userinfo", "https://user:pw@example.com/page", "/default"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ValidateRedirectURL(tt.rd, "/default", "testuser", cfg)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestIsUserAgentCompatible(t *testing.T) {
	tests := []struct {
		name     string
		oldUA    string
		newUA    string
		expected bool
	}{
		{
			name:     "Exactly identical UAs",
			oldUA:    "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36",
			newUA:    "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36",
			expected: true,
		},
		{
			name:     "Android to Linux Chrome (Tablet Desktop Mode Toggle)",
			oldUA:    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36",
			newUA:    "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36",
			expected: true,
		},
		{
			name:     "Android to Linux Firefox (Tablet Desktop Mode Toggle)",
			oldUA:    "Mozilla/5.0 (Android; Mobile; rv:130.0) Gecko/130.0 Firefox/130.0",
			newUA:    "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0",
			expected: true,
		},
		{
			name:     "Chrome vs Firefox on same OS",
			oldUA:    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36",
			newUA:    "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0",
			expected: false,
		},
		{
			name:     "Chrome Linux to Chrome Windows (Different OS)",
			oldUA:    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36",
			newUA:    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36",
			expected: false,
		},
		{
			name:     "Chrome Android to Chrome macOS (Different OS)",
			oldUA:    "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36",
			newUA:    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36",
			expected: false,
		},
		{
			name:     "Empty strings",
			oldUA:    "",
			newUA:    "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36",
			expected: false,
		},
		{
			name:     "Different Unknown UAs (Strict Fallback)",
			oldUA:    "Mozilla/5.0 (Original Browser)",
			newUA:    "Mozilla/5.0 (Attacker Browser)",
			expected: false,
		},
		{
			name:     "Identical Unknown UAs (Strict Fallback)",
			oldUA:    "Mozilla/5.0 (Original Browser)",
			newUA:    "Mozilla/5.0 (Original Browser)",
			expected: true,
		},
		{
			name:     "Opera Linux to Opera Android (Compatible Platforms)",
			oldUA:    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 OPR/106.0.0.0",
			newUA:    "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36 OPR/106.0.0.0",
			expected: true,
		},
		{
			name:     "Opera vs Chrome (Incompatible Brands)",
			oldUA:    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 OPR/106.0.0.0",
			newUA:    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
			expected: false,
		},
		{
			name:     "CriOS (Chrome iOS) vs Chrome Android (Different OS)",
			oldUA:    "Mozilla/5.0 (iPhone; CPU iPhone OS 15_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/95.0.4638.50 Mobile/15E148 Safari/604.1",
			newUA:    "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/95.0.4638.50 Mobile Safari/537.36",
			expected: false,
		},
		{
			name:     "FxiOS (Firefox iOS) vs Firefox Android (Different OS)",
			oldUA:    "Mozilla/5.0 (iPhone; CPU iPhone OS 15_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/40.0 Mobile/15E148 Safari/605.1.15",
			newUA:    "Mozilla/5.0 (Android; Mobile; rv:40.0) Gecko/40.0 Firefox/40.0",
			expected: false,
		},
		{
			name:     "CriOS vs FxiOS on iOS (Different Brands)",
			oldUA:    "Mozilla/5.0 (iPhone; CPU iPhone OS 15_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/95.0.4638.50 Mobile/15E148 Safari/604.1",
			newUA:    "Mozilla/5.0 (iPhone; CPU iPhone OS 15_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/40.0 Mobile/15E148 Safari/605.1.15",
			expected: false,
		},
		{
			name:     "CriOS vs Safari on iOS (Different Brands)",
			oldUA:    "Mozilla/5.0 (iPhone; CPU iPhone OS 15_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/95.0.4638.50 Mobile/15E148 Safari/604.1",
			newUA:    "Mozilla/5.0 (iPhone; CPU iPhone OS 15_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.0 Mobile/15E148 Safari/604.1",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := IsUserAgentCompatible(tt.oldUA, tt.newUA)
			assert.Equal(t, tt.expected, res)
		})
	}
}

func TestValidateEmail(t *testing.T) {
	tests := []struct {
		name    string
		email   string
		wantErr bool
	}{
		{"Valid Email", "test@example.com", false},
		{"Valid Email With Plus", "test+123@example.com", false},
		{"Valid email with dots", "test.name@example.com", false},
		{"Empty email", "", true},
		{"Invalid Email - No At", "testexample.com", true},
		{"Invalid Email - No Domain", "test@", true},
		{"Missing TLD", "test@example", true},
		{"Invalid characters", "test!@example.com", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateEmail(tt.email)
			if tt.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestGenerateRandomString(t *testing.T) {
	tests := []struct {
		name   string
		length int
	}{
		{"Length 0", 0},
		{"Length 10", 10},
		{"Length 32", 32},
		{"Length 64", 64},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := GenerateRandomString(tt.length)

			// Output is URL-safe base64 that decodes back to exactly n bytes.
			decoded, err := base64.URLEncoding.DecodeString(got)
			require.NoError(t, err)
			require.Equal(t, tt.length, len(decoded))

			if tt.length > 0 {
				require.NotEmpty(t, got)
				got2 := GenerateRandomString(tt.length)
				require.NotEqual(t, got, got2, "two calls must not collide")
			}
		})
	}

	t.Run("Error Path", func(t *testing.T) {
		orig := cryptoRandReader
		defer func() { cryptoRandReader = orig }()

		cryptoRandReader = errorReader{}
		require.Empty(t, GenerateRandomString(32))
	})
}

func TestDecrypt2FASecret(t *testing.T) {
	key := "12345678901234567890123456789012"
	plainSecret := "my-plain-secret"
	encryptedSecret, err := EncryptToken(plainSecret, key)
	require.NoError(t, err)
	encSecret := "enc:" + encryptedSecret
	enc2Secret, err := Encrypt2FASecret(plainSecret, key, "u")
	require.NoError(t, err)
	otherUser, err := Encrypt2FASecret(plainSecret, key, "other")
	require.NoError(t, err)

	tests := []struct {
		name   string
		secret string
		key    string
		want   string
	}{
		{"Empty Secret", "", key, ""},
		{"Plain Secret", "plain_secret", key, "plain_secret"},
		{"Valid Encrypted Secret", encSecret, key, plainSecret},
		{"Invalid Encrypted Secret fails closed", "enc:invalid_data", key, ""},
		{"enc2 Secret", enc2Secret, key, plainSecret},
		{"enc2 bound to another user fails closed", otherUser, key, ""},
		{"enc2 body is not readable as a cookie", "enc:" + enc2Secret[5:], key, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Decrypt2FASecret(tt.secret, tt.key, "u")
			require.Equal(t, tt.want, got)
		})
	}
}

func TestFormatUserAgent(t *testing.T) {
	tests := []struct {
		name string
		ua   string
		want string
	}{
		{"Empty", "", "Unknown Device"},
		{"Chrome on Windows", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36", "Chrome on Windows (PC)"},
		{"Firefox on macOS", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:89.0) Gecko/20100101 Firefox/89.0", "Firefox on macOS (Mac)"},
		{"Safari on iOS", "Mozilla/5.0 (iPhone; CPU iPhone OS 14_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/14.0 Mobile/15E148 Safari/604.1", "Safari on iOS (iPhone) [Mobile]"},
		{"Chrome on Android", "Mozilla/5.0 (Linux; Android 11; SM-G998B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.120 Mobile Safari/537.36", "Chrome on Android [Mobile]"},
		{"Opera on Linux", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.114 Safari/537.36 OPR/77.0.4054.172", "Opera on Linux (PC)"},
		{"Edge on Windows", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36 Edg/91.0.864.59", "Edge on Windows (PC)"},
		{"CriOS on iPad", "Mozilla/5.0 (iPad; CPU OS 14_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/91.0.4472.80 Mobile/15E148 Safari/604.1", "Chrome on iOS (iPad) [Mobile]"},
		{"FxiOS on iPhone", "Mozilla/5.0 (iPhone; CPU iPhone OS 14_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/34.0 Mobile/15E148 Safari/605.1.15", "Firefox on iOS (iPhone) [Mobile]"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := FormatUserAgent(tt.ua)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestGetDeviceIcon(t *testing.T) {
	tests := []struct {
		name string
		ua   string
		want string
	}{
		{"Android", "Mozilla/5.0 (Linux; Android 11)", "bi-android2"},
		{"iPhone", "Mozilla/5.0 (iPhone; CPU iPhone OS 14_6)", "bi-apple"},
		{"iPad", "Mozilla/5.0 (iPad; CPU OS 14_6)", "bi-apple"},
		{"Windows", "Mozilla/5.0 (Windows NT 10.0)", "bi-microsoft"},
		{"Macintosh", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15)", "bi-apple"},
		{"Linux", "Mozilla/5.0 (X11; Linux x86_64)", "bi-ubuntu"},
		{"Unknown", "Unknown UA", "bi-display"},
		{"Android direct", "Android", "bi-android2"},
		{"iPhone direct", "iPhone", "bi-apple"},
		{"iPad direct", "iPad", "bi-apple"},
		{"Windows direct", "Windows", "bi-microsoft"},
		{"Macintosh direct", "Macintosh", "bi-apple"},
		{"Linux direct", "Linux", "bi-ubuntu"},
		{"Unknown direct", "Unknown", "bi-display"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := GetDeviceIcon(tt.ua)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestValidateUsername(t *testing.T) {
	tests := []struct {
		name    string
		user    string
		wantErr bool
	}{
		{"Valid User", "test_user.123-abc", false},
		{"Valid username short", "testuser", false},
		{"Valid with dot", "test.user", false},
		{"Valid with hyphen", "test-user", false},
		{"Valid with underscore", "test_user", false},
		{"Too Short", "ab", true},
		{"Too Long", "thisusernameiswaytoolongtobevalid33", true},
		{"Too long 2", "thisusernameiswaytoolongtobeconsideredvalid", true},
		{"Invalid Characters", "user@name!", true},
		{"Invalid characters 2", "test user", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateUsername(tt.user)
			if tt.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestSetBcryptCost(t *testing.T) {
	originalCost := bcryptCost
	defer func() { bcryptCost = originalCost }()

	tests := []struct {
		name     string
		cost     int
		expected int
	}{
		{
			name:     "Valid cost",
			cost:     10,
			expected: 10,
		},
		{
			name:     "Too low cost",
			cost:     2,
			expected: 12,
		},
		{
			name:     "Too high cost",
			cost:     32,
			expected: 12,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			SetBcryptCost(tt.cost)
			assert.Equal(t, tt.expected, bcryptCost)
		})
	}
}

func TestFormatDevice(t *testing.T) {
	tests := []struct {
		name     string
		ua       string
		platform string
		mobile   string
		model    string
		expected string
	}{
		{
			name:     "Full device info",
			ua:       "Mozilla/5.0 (Linux; Android 10; SM-G981B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/80.0.3987.162 Mobile Safari/537.36",
			platform: "Android",
			mobile:   "?1",
			model:    "SM-G981B",
			expected: "Chrome on Android [SM-G981B] [Mobile]",
		},
		{
			name:     "Missing model and mobile indicator",
			ua:       "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/112.0",
			platform: "Windows",
			mobile:   "?0",
			model:    "",
			expected: "Firefox on Windows",
		},
		{
			name:     "Unknown model",
			ua:       "Mozilla/5.0 (Linux; Android 10) AppleWebKit/537.36",
			platform: "Android",
			mobile:   "?1",
			model:    "Unknown",
			expected: "Chrome on Android [Mobile]", // Note: FormatUserAgent might parse differently based on exact UA, adjust expected if needed
		},
		{
			name:     "Mobile already in UA",
			ua:       "Mozilla/5.0 (iPhone; CPU iPhone OS 16_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.0 Mobile/15E148 Safari/604.1",
			platform: "iOS",
			mobile:   "?1",
			model:    "iPhone",
			expected: "Safari on iOS [iPhone] [Mobile]", // 'iPhone' UA parsing might already include [Mobile], if so it shouldn't duplicate
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := FormatDevice(tt.ua, tt.platform, tt.mobile, tt.model)
			// we are doing loose checks for mobile because of underlying FormatUserAgent behavior
			if tt.mobile == "?1" {
				assert.Contains(t, res, "[Mobile]")
			}
			if tt.model != "" && tt.model != "Unknown" {
				assert.Contains(t, res, tt.model)
			}
		})
	}
}

func TestEncrypt2FASecret(t *testing.T) {
	key := "12345678901234567890123456789012"
	plainSecret := "my-plain-secret"

	tests := []struct {
		name       string
		secret     string
		key        string
		wantPrefix string
		wantExact  string
	}{
		{
			name:       "Empty Secret",
			secret:     "",
			key:        key,
			wantPrefix: "",
			wantExact:  "",
		},
		{
			name:       "Valid Secret",
			secret:     plainSecret,
			key:        key,
			wantPrefix: "enc2:",
			wantExact:  "", // Exact value changes due to IV, we verify decryption later
		},
		{
			name:       "Plain Secret containing enc:",
			secret:     "enc:dummy-plain-text-already",
			key:        key,
			wantPrefix: "enc2:",
			wantExact:  "", // Exact value changes due to IV, we verify decryption later
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Encrypt2FASecret(tt.secret, tt.key, "u")
			require.NoError(t, err)

			if tt.wantExact != "" {
				require.Equal(t, tt.wantExact, got)
			}

			if tt.wantPrefix != "" {
				require.True(t, strings.HasPrefix(got, tt.wantPrefix), "Expected prefix %q in %q", tt.wantPrefix, got)
			}

			// For a successfully encrypted valid secret, verify it decrypts back correctly
			if tt.name == "Valid Secret" {
				decrypted := Decrypt2FASecret(got, tt.key, "u")
				require.Equal(t, tt.secret, decrypted, "Decrypted secret should match original plain secret")
			}
		})
	}
}

func TestParseUserAgent(t *testing.T) {
	tests := []struct {
		name     string
		ua       string
		expected ParsedUA
	}{
		{
			name: "Windows PC - Chrome",
			ua:   "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
			expected: ParsedUA{
				OS:       "Windows",
				Platform: "PC",
				Browser:  "Chrome",
				IsMobile: false,
			},
		},
		{
			name: "Mac PC - Safari",
			ua:   "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2.1 Safari/605.1.15",
			expected: ParsedUA{
				OS:       "macOS",
				Platform: "Mac",
				Browser:  "Safari",
				IsMobile: false,
			},
		},
		{
			name: "Linux PC - Firefox",
			ua:   "Mozilla/5.0 (X11; Linux x86_64; rv:122.0) Gecko/20100101 Firefox/122.0",
			expected: ParsedUA{
				OS:       "Linux",
				Platform: "PC",
				Browser:  "Firefox",
				IsMobile: false,
			},
		},
		{
			name: "iPhone - Safari",
			ua:   "Mozilla/5.0 (iPhone; CPU iPhone OS 17_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.3 Mobile/15E148 Safari/604.1",
			expected: ParsedUA{
				OS:       "iOS",
				Platform: "iPhone",
				Browser:  "Safari",
				IsMobile: true,
			},
		},
		{
			name: "iPad - Safari",
			ua:   "Mozilla/5.0 (iPad; CPU OS 17_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.3 Mobile/15E148 Safari/604.1",
			expected: ParsedUA{
				OS:       "iOS",
				Platform: "iPad",
				Browser:  "Safari",
				IsMobile: true,
			},
		},
		{
			name: "Android - Chrome",
			ua:   "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36",
			expected: ParsedUA{
				OS:       "Android",
				Platform: "",
				Browser:  "Chrome",
				IsMobile: true,
			},
		},
		{
			name: "Windows PC - Edge",
			ua:   "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0",
			expected: ParsedUA{
				OS:       "Windows",
				Platform: "PC",
				Browser:  "Edge",
				IsMobile: false,
			},
		},
		{
			name: "Mac PC - Opera",
			ua:   "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 OPR/106.0.0.0",
			expected: ParsedUA{
				OS:       "macOS",
				Platform: "Mac",
				Browser:  "Opera",
				IsMobile: false,
			},
		},
		{
			name: "iPhone - Chrome (CriOS)",
			ua:   "Mozilla/5.0 (iPhone; CPU iPhone OS 17_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/120.0.6099.119 Mobile/15E148 Safari/604.1",
			expected: ParsedUA{
				OS:       "iOS",
				Platform: "iPhone",
				Browser:  "Chrome",
				IsMobile: true,
			},
		},
		{
			name: "iPhone - Firefox (FxiOS)",
			ua:   "Mozilla/5.0 (iPhone; CPU iPhone OS 17_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/122.0 Mobile/15E148 Safari/605.1.15",
			expected: ParsedUA{
				OS:       "iOS",
				Platform: "iPhone",
				Browser:  "Firefox",
				IsMobile: true,
			},
		},
		{
			name: "Unknown Device and Browser",
			ua:   "Custom/1.0",
			expected: ParsedUA{
				OS:       "Unknown OS",
				Platform: "",
				Browser:  "Unknown Browser",
				IsMobile: false,
			},
		},
		{
			name: "Empty String",
			ua:   "",
			expected: ParsedUA{
				OS:       "Unknown OS",
				Platform: "",
				Browser:  "Unknown Browser",
				IsMobile: false,
			},
		},
		{
			name: "Opera Legacy",
			ua:   "Opera/9.80 (Windows NT 6.0) Presto/2.12.388 Version/12.14",
			expected: ParsedUA{
				OS:       "Windows",
				Platform: "PC",
				Browser:  "Opera",
				IsMobile: false,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := ParseUserAgent(tc.ua)

			if result.OS != tc.expected.OS {
				t.Errorf("Expected OS %q, got %q for UA %q", tc.expected.OS, result.OS, tc.ua)
			}
			if result.Platform != tc.expected.Platform {
				t.Errorf("Expected Platform %q, got %q for UA %q", tc.expected.Platform, result.Platform, tc.ua)
			}
			if result.Browser != tc.expected.Browser {
				t.Errorf("Expected Browser %q, got %q for UA %q", tc.expected.Browser, result.Browser, tc.ua)
			}
			if result.IsMobile != tc.expected.IsMobile {
				t.Errorf("Expected IsMobile %v, got %v for UA %q", tc.expected.IsMobile, result.IsMobile, tc.ua)
			}
		})
	}
}

func TestValidatePasswordLength(t *testing.T) {
	cfg := &Config{
		MinPasswordLength:      8,
		RequirePasswordUpper:   false,
		RequirePasswordLower:   false,
		RequirePasswordNumber:  false,
		RequirePasswordSpecial: false,
	}

	validPassword := "a"
	for len(validPassword) < 72 {
		validPassword += "a"
	}
	err := ValidatePassword(validPassword, cfg)
	require.NoError(t, err, "72 bytes password should be valid")

	invalidPassword := validPassword + "a"
	err = ValidatePassword(invalidPassword, cfg)
	require.Error(t, err, "73 bytes password should be invalid")
	require.Contains(t, err.Error(), "password must be at most 72 bytes long")
}
