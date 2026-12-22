package core

import (
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A TOTP and a passkey setup for the same pending enrollment cannot both win.
func TestSetupPasskeyEnrollmentLosesToTOTP(t *testing.T) {
	sqlSecurityFixture(t)
	SetBcryptCost(4)
	t.Cleanup(func() { SetBcryptCost(12) })
	require.NoError(t, CreateUser("race-user", "Password123", "", false, ""))
	gen := currentGen(t, "race-user")
	id := strings.Repeat("b", 64)
	require.NoError(t, StoreAuthArtifact(PendingEnrollment, id, []byte(PendingTokenValue("race-user", gen)), "race-user", gen, 10*time.Minute))
	encrypted, err := Encrypt2FASecret("SECRET", ServerSecret, "race-user")
	require.NoError(t, err)
	ok, err := CompleteSecondFactorEnrollment(id, "race-user", gen, encrypted)
	require.NoError(t, err)
	require.True(t, ok)

	// A second proof (e.g. a parallel login) must not add a passkey now.
	id2 := strings.Repeat("c", 64)
	require.NoError(t, StoreAuthArtifact(PendingEnrollment, id2, []byte(PendingTokenValue("race-user", gen)), "race-user", gen, 10*time.Minute))
	ok, err = CompleteSetupPasskeyEnrollment(id2, "race-user", gen, &webauthn.Credential{ID: []byte("cred")})
	require.NoError(t, err)
	assert.False(t, ok)
	has, err := HasPasskey("race-user")
	require.NoError(t, err)
	assert.False(t, has)
}

func TestSaveWebAuthnCredentialRejectsDuplicate(t *testing.T) {
	sqlSecurityFixture(t)
	SetBcryptCost(4)
	t.Cleanup(func() { SetBcryptCost(12) })
	require.NoError(t, CreateUser("dup-user", "Password123", "", false, ""))
	gen := currentGen(t, "dup-user")
	cred := &webauthn.Credential{ID: []byte("same")}
	require.NoError(t, SaveWebAuthnCredential("dup-user", cred, gen))
	require.ErrorIs(t, SaveWebAuthnCredential("dup-user", cred, gen), ErrPasskeyExists)
}

func TestGenerateRecoveryCodesRequiresTOTP(t *testing.T) {
	sqlSecurityFixture(t)
	SetBcryptCost(4)
	t.Cleanup(func() { SetBcryptCost(12) })
	require.NoError(t, CreateUser("nocodes", "Password123", "", false, ""))
	_, err := GenerateRecoveryCodes("nocodes")
	require.ErrorIs(t, err, ErrTOTPNotEnabled)
}

func TestUpdateUserAdminFlagRevokesSessions(t *testing.T) {
	sqlSecurityFixture(t)
	SetBcryptCost(4)
	t.Cleanup(func() { SetBcryptCost(12) })
	require.NoError(t, CreateUser("demoted", "Password123", "", true, ""))
	before := currentGen(t, "demoted")
	require.NoError(t, UpdateUser("demoted", map[string]interface{}{"email": "d@example.com"}))
	assert.Equal(t, before, currentGen(t, "demoted"))
	require.NoError(t, UpdateUser("demoted", map[string]interface{}{"is_admin": "0"}))
	assert.NotEqual(t, before, currentGen(t, "demoted"))
	require.ErrorIs(t, UpdateUser("nobody-here", map[string]interface{}{"groups": "x"}), ErrUserNotFound)
}

func TestValidatePasswordUnicodeAndPunctuation(t *testing.T) {
	cfg := &Config{MinPasswordLength: 8, RequirePasswordUpper: true, RequirePasswordLower: true, RequirePasswordNumber: true, RequirePasswordSpecial: true}
	assert.NoError(t, ValidatePassword("Abcdefg1-", cfg))
	assert.NoError(t, ValidatePassword("Abcdefg1€", cfg))
	// Eight runes but more bytes still counts as eight characters.
	assert.NoError(t, ValidatePassword("Aüüüü1!x", &Config{MinPasswordLength: 8}))
	assert.Error(t, ValidatePassword("Aüü1!", &Config{MinPasswordLength: 8}))
	assert.Error(t, ValidateEmail(strings.Repeat("a", 250)+"@example.com"))
}

// The reverse order: the passkey wins (no enrollment secret stored), then
// a TOTP enrollment on another proof is refused.
func TestSetupPasskeyEnrollmentWinsBeforeTOTP(t *testing.T) {
	sqlSecurityFixture(t)
	SetBcryptCost(4)
	t.Cleanup(func() { SetBcryptCost(12) })
	require.NoError(t, CreateUser("pk-first", "Password123", "", false, ""))
	gen := currentGen(t, "pk-first")
	id := strings.Repeat("d", 64)
	require.NoError(t, StoreAuthArtifact(PendingEnrollment, id, []byte(PendingTokenValue("pk-first", gen)), "pk-first", gen, 10*time.Minute))
	ok, err := CompleteSetupPasskeyEnrollment(id, "pk-first", gen, &webauthn.Credential{ID: []byte("cred")})
	require.NoError(t, err)
	require.True(t, ok)
	has, err := HasPasskey("pk-first")
	require.NoError(t, err)
	assert.True(t, has)

	id2 := strings.Repeat("e", 64)
	require.NoError(t, StoreAuthArtifact(PendingEnrollment, id2, []byte(PendingTokenValue("pk-first", gen)), "pk-first", gen, 10*time.Minute))
	encrypted, err := Encrypt2FASecret("SECRET", ServerSecret, "pk-first")
	require.NoError(t, err)
	ok, err = CompleteSecondFactorEnrollment(id2, "pk-first", gen, encrypted)
	require.NoError(t, err)
	assert.False(t, ok)
}
