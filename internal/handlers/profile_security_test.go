package handlers

import (
	"testing"

	"rauth/internal/core"

	"github.com/stretchr/testify/assert"
)

func TestSecurityScore(t *testing.T) {
	assert.Equal(t, 0, securityScore(false, 0, 0))
	assert.Equal(t, 1, securityScore(true, 0, 2))
	assert.Equal(t, 2, securityScore(true, 0, 3))
	assert.Equal(t, 2, securityScore(false, 2, 10)) // recovery codes need TOTP
	assert.Equal(t, 4, securityScore(true, 2, 3))
}

func TestUnusualSignIns(t *testing.T) {
	ev := func(action, country, device string) core.AuditLog {
		d := map[string]interface{}{"country": country}
		if device != "" {
			d["device"] = device
		}
		return core.AuditLog{Action: action, Details: d}
	}
	logs := []core.AuditLog{ // newest first
		ev("LOGIN_SUCCESS", "Tailscale", "Firefox on Linux"),  // label: known network, known device
		ev("LOGIN_SUCCESS_PASSKEY", "AT", "Safari on iPhone"), // new device
		ev("LOGIN_FAILED", "RU", ""),                          // not a sign-in
		ev("LOGIN_SUCCESS", "DE", "Firefox on Linux"),         // new country
		ev("LOGIN_SUCCESS", "AT", "Firefox on Linux"),         // seen before
		ev("LOGIN_SUCCESS", "AT", "Firefox on Linux"),         // oldest: never flagged
	}
	assert.Equal(t, []bool{false, true, false, true, false, false}, unusualSignIns(logs))
	assert.Empty(t, unusualSignIns(nil))

	// The first sign-in that records a device after older device-less events is not new.
	upgrade := []core.AuditLog{ev("LOGIN_SUCCESS", "AT", "Firefox on Linux"), ev("LOGIN_SUCCESS", "AT", "")}
	assert.Equal(t, []bool{false, false}, unusualSignIns(upgrade))
}
