package core

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"golang.org/x/crypto/hkdf"
	"io"
	"log/slog"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

// cryptoRandReader is the source of randomness for GenerateRandomString. It
// defaults to crypto/rand.Reader and is only overridden in tests to exercise
// the read-failure path.
var cryptoRandReader = rand.Reader

var (
	emailRegex = regexp.MustCompile(`^[a-zA-Z0-9._%+-]+@([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$`)
)

func ValidateEmail(email string) error {
	if email == "" {
		return errors.New("email is required")
	}
	if len(email) > 254 {
		return errors.New("email must be at most 254 characters")
	}
	if !emailRegex.MatchString(email) {
		return errors.New("invalid email format")
	}
	return nil
}

func ValidatePassword(password string, cfg *Config) error {
	if utf8.RuneCountInString(password) < cfg.MinPasswordLength {
		return fmt.Errorf("password must be at least %d characters long", cfg.MinPasswordLength)
	}
	// bcrypt silently truncates input beyond 72 bytes, so anything longer would
	// have its suffix ignored. Reject it explicitly to avoid that surprise.
	if len(password) > 72 {
		return fmt.Errorf("password must be at most 72 bytes long")
	}
	if cfg.CheckCommonPasswords && isCommonPassword(password) {
		return fmt.Errorf("password is too common; please choose a less predictable one")
	}
	hasUpper := false
	hasLower := false
	hasNumber := false
	hasSpecial := false

	for _, c := range password {
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= '0' && c <= '9':
			hasNumber = true
		case unicode.IsPunct(c) || unicode.IsSymbol(c):
			hasSpecial = true
		}
	}

	if cfg.RequirePasswordUpper && !hasUpper {
		return fmt.Errorf("password must contain at least one uppercase letter")
	}
	if cfg.RequirePasswordLower && !hasLower {
		return fmt.Errorf("password must contain at least one lowercase letter")
	}
	if cfg.RequirePasswordNumber && !hasNumber {
		return fmt.Errorf("password must contain at least one number")
	}
	if cfg.RequirePasswordSpecial && !hasSpecial {
		return fmt.Errorf("password must contain at least one special character")
	}

	return nil
}

// bcryptCost is the configurable work factor used by HashPassword. It is set
// once at startup via SetBcryptCost and read without locking thereafter.
var bcryptCost = 12

// SetBcryptCost applies a configured bcrypt cost, clamping it to the values
// bcrypt actually supports and falling back to a safe default otherwise.
func SetBcryptCost(cost int) {
	if cost < bcrypt.MinCost || cost > bcrypt.MaxCost {
		slog.Warn("Invalid BCRYPT_COST, falling back to default", "requested", cost, "default", 12)
		cost = 12
	}
	bcryptCost = cost
}

func HashPassword(password string) (string, error) {
	bytes, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
	return string(bytes), err
}

func CheckPasswordHash(password, hash string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	return err == nil
}

func getAESKey(key string) []byte {
	return hkdfKey(key, "rauth-aes-key")
}

// deriveKey returns a 32-byte purpose-specific key derived from SERVER_SECRET,
// so independent uses (e.g. recovery-code hashing) never share key material.
func deriveKey(purpose string) []byte {
	return hkdfKey(ServerSecret, purpose)
}

func hkdfKey(secret, info string) []byte {
	hash := sha256.New
	hk := hkdf.New(hash, []byte(secret), nil, []byte(info))
	derivedKey := make([]byte, 32)
	if _, err := io.ReadFull(hk, derivedKey); err != nil {
		// This should never happen with HKDF unless there's a serious system failure
		panic(err)
	}
	return derivedKey
}

func EncryptToken(text string, key string) (string, error) {
	block, err := aes.NewCipher(getAESKey(key))
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}

	ciphertext := gcm.Seal(nonce, nonce, []byte(text), nil)
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

func DecryptToken(encryptedText string, key string) (string, error) {
	data, err := base64.StdEncoding.DecodeString(encryptedText)
	if err != nil {
		return "", err
	}

	return decryptWithKey(data, getAESKey(key))
}

func decryptWithKey(data []byte, key []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return "", errors.New("ciphertext too short")
	}

	nonce, ciphertext := data[:nonceSize], data[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", err
	}

	return string(plaintext), nil
}

// GenerateRandomString returns a URL-safe, base64-encoded string backed by n
// bytes of cryptographically secure randomness. It returns an empty string if
// the system RNG cannot be read.
func GenerateRandomString(n int) string {
	b := make([]byte, n)
	if _, err := io.ReadFull(cryptoRandReader, b); err != nil {
		// Highly unlikely unless the OS RNG is exhausted or broken.
		slog.Error("Failed to generate random string", "error", err)
		return ""
	}
	return base64.URLEncoding.EncodeToString(b)
}

// Encrypt2FASecret encrypts a TOTP secret for storage. It fails closed: on an
// encryption error it returns an error instead of storing the plaintext.
// New values use "enc2:": a TOTP-only key and the username as AAD, so a
// ciphertext cannot be decrypted as a cookie or moved to another account.
func Encrypt2FASecret(secret, key, username string) (string, error) {
	if secret == "" {
		return "", nil
	}
	gcm, err := totpGCM(key)
	if err != nil {
		return "", fmt.Errorf("encrypt 2FA secret: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("encrypt 2FA secret: %w", err)
	}
	return "enc2:" + base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(secret), []byte(username))), nil
}

func totpGCM(key string) (cipher.AEAD, error) {
	block, err := aes.NewCipher(hkdfKey(key, "rauth-totp-secret-v2"))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Decrypt2FASecret returns the plaintext TOTP secret. Legacy unprefixed values
// are returned as-is and legacy "enc:" values (shared key, no AAD) stay
// readable and are left as they are (only new enrollments write "enc2:",
// so old nodes keep verifying existing secrets during a roll). A value that
// fails to decrypt yields "", which callers must treat as "no usable secret"
// (fail closed) rather than falling back to the stored ciphertext.
func Decrypt2FASecret(secret, key, username string) string {
	if secret == "" {
		return ""
	}
	var decrypted string
	var err error
	switch {
	case strings.HasPrefix(secret, "enc2:"):
		var data []byte
		var gcm cipher.AEAD
		if data, err = base64.StdEncoding.DecodeString(secret[5:]); err == nil {
			if gcm, err = totpGCM(key); err == nil {
				err = errors.New("ciphertext too short")
				if len(data) >= gcm.NonceSize() {
					var plain []byte
					plain, err = gcm.Open(nil, data[:gcm.NonceSize()], data[gcm.NonceSize():], []byte(username))
					decrypted = string(plain)
				}
			}
		}
	case strings.HasPrefix(secret, "enc:"):
		decrypted, err = DecryptToken(secret[4:], key)
		// A pre-enc2 node's startup migration may have wrapped an enc2 value.
		if err == nil && strings.HasPrefix(decrypted, "enc2:") {
			return Decrypt2FASecret(decrypted, key, username)
		}
	default:
		return secret // Already plain
	}
	if err != nil {
		slog.Error("Failed to decrypt stored 2FA secret", "error", err)
		return ""
	}
	return decrypted
}

func FormatUserAgent(ua string) string {
	if ua == "" {
		return "Unknown Device"
	}
	parsed := ParseUserAgent(ua)
	details := fmt.Sprintf("%s on %s", parsed.Browser, parsed.OS)
	if parsed.Platform != "" {
		details += " (" + parsed.Platform + ")"
	}
	if parsed.IsMobile {
		details += " [Mobile]"
	}
	return details
}

func FormatDevice(ua, platform, mobile, model string) string {
	friendlyUA := FormatUserAgent(ua)
	if model != "" && model != "Unknown" {
		friendlyUA += fmt.Sprintf(" [%s]", strings.Trim(model, `"`))
	}
	if mobile == "?1" {
		if !strings.Contains(friendlyUA, "[Mobile]") {
			friendlyUA += " [Mobile]"
		}
	}
	return friendlyUA
}

func GetDeviceIcon(ua string) string {
	if strings.Contains(ua, "Android") {
		return "bi-android2"
	} else if strings.Contains(ua, "iPhone") || strings.Contains(ua, "iPad") {
		return "bi-apple"
	} else if strings.Contains(ua, "Windows") {
		return "bi-microsoft"
	} else if strings.Contains(ua, "Macintosh") {
		return "bi-apple"
	} else if strings.Contains(ua, "Linux") {
		return "bi-ubuntu"
	}
	return "bi-display"
}

// ValidateRedirectURL safely validates and sanitizes a redirect URL
func ValidateRedirectURL(rd, defaultRedirect, username string, cfg *Config) string {
	rd = strings.TrimSpace(rd)
	if rd == "" {
		return defaultRedirect
	}

	// Prevent protocol-relative redirects and potential browser normalisation bypasses (e.g., //evil.com, /\evil.com, \\evil.com, \evil.com)
	if strings.HasPrefix(rd, "//") || strings.HasPrefix(rd, "/\\") || strings.HasPrefix(rd, "\\") {
		slog.Warn("Protocol-relative redirect attempted", "url", rd, "user", username)
		return defaultRedirect
	}

	parsedURL, err := url.Parse(rd)
	if err != nil {
		return defaultRedirect
	}

	if parsedURL.User != nil {
		slog.Warn("Redirect with userinfo attempted", "user", username)
		return defaultRedirect
	}

	if parsedURL.IsAbs() {
		// Check for allowed host and scheme (http/https) to prevent XSS
		if (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || !cfg.IsAllowedHost(parsedURL.Hostname()) {
			slog.Warn("Unsafe absolute redirect attempted", "host", parsedURL.Hostname(), "scheme", parsedURL.Scheme, "user", username)
			return defaultRedirect
		}
		return rd
	}

	// Relative URL - ensure it starts with / and not // (checked above)
	if !strings.HasPrefix(rd, "/") {
		return "/" + rd
	}

	return rd
}

type ParsedUA struct {
	OS       string
	Browser  string
	Platform string
	IsMobile bool
}

func ParseUserAgent(ua string) ParsedUA {
	os := "Unknown OS"
	platform := ""
	isMobile := false

	if strings.Contains(ua, "Android") {
		os = "Android"
		isMobile = true
	} else if strings.Contains(ua, "iPhone") {
		os = "iOS"
		isMobile = true
		platform = "iPhone"
	} else if strings.Contains(ua, "iPad") {
		os = "iOS"
		isMobile = true
		platform = "iPad"
	} else if strings.Contains(ua, "Windows") {
		os = "Windows"
		platform = "PC"
	} else if strings.Contains(ua, "Macintosh") {
		os = "macOS"
		platform = "Mac"
	} else if strings.Contains(ua, "Linux") {
		os = "Linux"
		platform = "PC"
	}

	browser := "Unknown Browser"
	if strings.Contains(ua, "Opera/") || strings.Contains(ua, "OPR/") || strings.Contains(ua, "Opera") {
		browser = "Opera"
	} else if strings.Contains(ua, "Edg/") {
		browser = "Edge"
	} else if strings.Contains(ua, "CriOS/") {
		browser = "Chrome"
	} else if strings.Contains(ua, "FxiOS/") {
		browser = "Firefox"
	} else if strings.Contains(ua, "Chrome/") {
		browser = "Chrome"
	} else if strings.Contains(ua, "Firefox/") {
		browser = "Firefox"
	} else if strings.Contains(ua, "Safari/") && !strings.Contains(ua, "Chrome/") && !strings.Contains(ua, "CriOS/") && !strings.Contains(ua, "FxiOS/") {
		browser = "Safari"
	}

	return ParsedUA{OS: os, Browser: browser, Platform: platform, IsMobile: isMobile}
}

func IsUserAgentCompatible(oldUA, newUA string) bool {
	if oldUA == newUA {
		return true
	}
	if oldUA == "" || newUA == "" {
		return false
	}

	oldParsed := ParseUserAgent(oldUA)
	newParsed := ParseUserAgent(newUA)

	// Fallback to strict string matching if browser or OS cannot be reliably parsed/identified
	if oldParsed.Browser == "Unknown Browser" || oldParsed.OS == "Unknown OS" ||
		newParsed.Browser == "Unknown Browser" || newParsed.OS == "Unknown OS" {
		return false // identical strings already returned true above
	}

	if oldParsed.Browser != newParsed.Browser {
		return false
	}

	// Treat Linux and Android as compatible platforms (tablet desktop/mobile toggles)
	isOldLinuxOrAndroid := (oldParsed.OS == "Linux" || oldParsed.OS == "Android")
	isNewLinuxOrAndroid := (newParsed.OS == "Linux" || newParsed.OS == "Android")
	if isOldLinuxOrAndroid && isNewLinuxOrAndroid {
		return true
	}

	return oldParsed.OS == newParsed.OS
}

func ValidateUsername(username string) error {
	if len(username) < 3 || len(username) > 32 {
		return fmt.Errorf("username must be between 3 and 32 characters long")
	}
	// Alphanumeric, underscores, hyphens, and dots
	// Optimization: Manual byte iteration is significantly faster than regexp.MatchString
	// for simple ASCII character class validation.
	for i := 0; i < len(username); i++ {
		c := username[i]
		switch {
		case c >= 'a' && c <= 'z':
			continue
		case c >= 'A' && c <= 'Z':
			continue
		case c >= '0' && c <= '9':
			continue
		case c == '.' || c == '_' || c == '-':
			continue
		default:
			return fmt.Errorf("username can only contain alphanumeric characters, dots, underscores, and hyphens")
		}
	}
	return nil
}
