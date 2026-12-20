package core

import (
	"net/smtp"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSendEmail_NotConfigured(t *testing.T) {
	// We don't want to actually send an email in tests anyway unless mocked
	err := os.Setenv("SMTP_HOST", "")
	require.NoError(t, err)
	defer func() {
		err := os.Unsetenv("SMTP_HOST")
		require.NoError(t, err)
	}()

	err = SendEmail("test@example.com", "Test Subject", "Test Body")
	assert.NoError(t, err) // Should return nil when not configured
}

func TestNotifications(t *testing.T) {
	t.Setenv("SMTP_HOST", "localhost")
	t.Setenv("SMTP_FROM", "rauth@example.com")
	t.Setenv("PUBLIC_URL", "https://rauth.example.com")

	var capturedFrom string
	var capturedTo []string
	var capturedMsg string

	origSendMail := sendMail
	defer func() { sendMail = origSendMail }()

	sendMail = func(addr string, a smtp.Auth, from string, to []string, msg []byte) error {
		capturedFrom = from
		capturedTo = to
		capturedMsg = string(msg)
		return nil
	}

	t.Run("SendLoginNotification", func(t *testing.T) {
		SendLoginNotification("user@example.com", "testuser<script>", "1.2.3.4", "TestCountry", "Chrome on Windows (PC)")

		assert.Equal(t, "rauth@example.com", capturedFrom)
		assert.Equal(t, []string{"user@example.com"}, capturedTo)
		assert.Contains(t, capturedMsg, "Subject: [RAuth] Security Alert: New Login Detected")
		assert.Contains(t, capturedMsg, "testuser&lt;script&gt;")
		assert.Contains(t, capturedMsg, "Chrome on Windows (PC)")
		assert.Contains(t, capturedMsg, "1.2.3.4")
		assert.Contains(t, capturedMsg, "TestCountry")
		assert.Contains(t, capturedMsg, "https://rauth.example.com/rauthprofile")
	})

	t.Run("SendPasswordChangeNotification", func(t *testing.T) {
		SendPasswordChangeNotification("user@example.com", "testuser", "5.6.7.8", "Chrome on Windows (PC)")

		assert.Contains(t, capturedMsg, "Subject: [RAuth] Security Alert: Password Changed")
		assert.Contains(t, capturedMsg, "testuser")
		assert.Contains(t, capturedMsg, "Chrome on Windows (PC)")
		assert.Contains(t, capturedMsg, "5.6.7.8")
	})

	t.Run("SendAccountCreatedNotification", func(t *testing.T) {
		SendAccountCreatedNotification("user@example.com", "newuser")

		assert.Contains(t, capturedMsg, "Subject: [RAuth] Welcome: Your Account is Ready")
		assert.Contains(t, capturedMsg, "newuser")
		assert.Contains(t, capturedMsg, "https://rauth.example.com/rauthlogin")
	})

	t.Run("Send2FAModifiedNotification", func(t *testing.T) {
		Send2FAModifiedNotification(TwoFactorNotificationOptions{Email: "user@example.com", Username: "testuser", Action: "Enabled", IP: "9.10.11.12", Device: "Firefox on Android [Mobile]"})

		assert.Contains(t, capturedMsg, "Subject: [RAuth] Security Alert: 2FA Enabled")
		assert.Contains(t, capturedMsg, "testuser")
		assert.Contains(t, capturedMsg, "Enabled")
		assert.Contains(t, capturedMsg, "Firefox on Android [Mobile]")
		assert.Contains(t, capturedMsg, "9.10.11.12")
	})
}

func TestSendEmail_HTMLWrap(t *testing.T) {
	err := os.Setenv("SMTP_HOST", "localhost")
	require.NoError(t, err)
	defer func() {
		err := os.Unsetenv("SMTP_HOST")
		require.NoError(t, err)
	}()

	var capturedMsg string
	oldSendMail := sendMail
	sendMail = func(addr string, a smtp.Auth, from string, to []string, msg []byte) error {
		capturedMsg = string(msg)
		return nil
	}
	defer func() { sendMail = oldSendMail }()

	err = SendEmail("test@example.com", "Plain Subject", "This is plain text")
	assert.NoError(t, err)
	assert.Contains(t, capturedMsg, "<html>")
	assert.Contains(t, capturedMsg, "This is plain text")

	err = SendEmail("test@example.com", "HTML Subject", "<html><body>HTML content</body></html>")
	assert.NoError(t, err)
	assert.True(t, strings.Count(capturedMsg, "<html>") == 1)
}

func TestSendAccountCreatedNotificationRobust(t *testing.T) {
	t.Setenv("SMTP_HOST", "smtp.example.com")
	t.Setenv("SMTP_FROM", "noreply@rauth.example.com")
	t.Setenv("PUBLIC_URL", "https://auth.example.com")

	var capturedFrom string
	var capturedTo []string
	var capturedMsg string

	origSendMail := sendMail
	defer func() { sendMail = origSendMail }()

	sendMail = func(addr string, a smtp.Auth, from string, to []string, msg []byte) error {
		capturedFrom = from
		capturedTo = to
		capturedMsg = string(msg)
		return nil
	}

	testEmail := "newuser@example.com"
	testUsername := "newuser<script>alert(1)</script>"

	SendAccountCreatedNotification(testEmail, testUsername)

	assert.Equal(t, "noreply@rauth.example.com", capturedFrom)
	assert.Equal(t, []string{testEmail}, capturedTo)
	assert.Contains(t, capturedMsg, "Subject: [RAuth] Welcome: Your Account is Ready")

	// Verify HTML escaping
	assert.Contains(t, capturedMsg, "newuser&lt;script&gt;alert(1)&lt;/script&gt;")
	assert.NotContains(t, capturedMsg, "<script>")

	// Verify Public URL usage
	assert.Contains(t, capturedMsg, "https://auth.example.com/rauthlogin")

	// Verify logo URL replacement
	assert.Contains(t, capturedMsg, "https://auth.example.com/static/favicon.png")

	// Verify it's wrapped in the template
	assert.Contains(t, capturedMsg, "<!DOCTYPE html>")
	assert.Contains(t, capturedMsg, "RAuth Security</h1>")
}

func TestSanitizeEmailHeader(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "leading space",
			input:    "  leading",
			expected: "leading",
		},
		{
			name:     "trailing space",
			input:    "trailing  ",
			expected: "trailing",
		},
		{
			name:     "both spaces",
			input:    "  both  ",
			expected: "both",
		},
		{
			name:     "inner newline",
			input:    "inner\nnewline",
			expected: "innernewline",
		},
		{
			name:     "mixed whitespace and newlines",
			input:    " \r\n  test  \n\r ",
			expected: "test",
		},
		{
			name:     "tab characters",
			input:    "\ttab\t",
			expected: "tab",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			actual := sanitizeEmailHeader(tt.input)
			assert.Equal(t, tt.expected, actual)
		})
	}
}

func TestSendEmailHeaders(t *testing.T) {
	t.Setenv("SMTP_HOST", "localhost")
	t.Setenv("SMTP_FROM", "RAuth <rauth@example.com>\r\nBcc: x@evil.test")
	t.Setenv("PUBLIC_URL", `https://rauth.example.com/"x`)
	var msg string
	origSendMail := sendMail
	defer func() { sendMail = origSendMail }()
	sendMail = func(_ string, _ smtp.Auth, _ string, _ []string, m []byte) error {
		msg = string(m)
		return nil
	}
	assert.Error(t, SendEmail("  ", "s", "b"))
	require.NoError(t, SendEmail("u@example.com", "s", "{{.LogoURL}}"))
	assert.Contains(t, msg, "MIME-Version: 1.0\r\n")
	assert.NotContains(t, msg, "\r\nBcc:")
	assert.Contains(t, msg, "&#34;x/static/favicon.png")
	assert.Contains(t, msg, "{{.LogoURL}}", "content must not receive the placeholder value")
}
