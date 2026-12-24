package core

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"rauth/internal/authstate"
)

// totpReplayWindow is how long a consumed TOTP code is remembered. It comfortably
// covers a single 30s step plus validation skew so a captured code cannot be
// replayed within its validity window.
const totpReplayWindow = 90 * time.Second

// TOTPCodeReused records a successfully validated TOTP code and reports whether
// it had already been used for this user. The first call for a (user, code) pair
// returns false and marks it; subsequent calls within the replay window return
// true. On a Redis error it fails closed (reports reuse): replay protection
// must not silently disappear during an outage, and the rate limiters already
// fail closed under the same conditions.
//
// totp.Validate trims surrounding whitespace before comparing, so the replay
// key uses the same trimmed form: " 123456" must count as "123456".
func TOTPCodeReused(username, code string) bool {
	code = strings.TrimSpace(code)
	if code == "" {
		return false
	}
	if securityCounters != nil {
		first, err := securityCounters.MarkTOTP(Ctx, username, code, totpReplayWindow)
		if err != nil {
			slog.Error("SQL TOTP replay check failed, failing closed", "user", username, "error", err)
			return true
		}
		return !first
	}
	key := "2fa_used:" + username + ":" + code
	ok, err := TokenDB.SetNX(Ctx, key, "1", totpReplayWindow).Result()
	if err != nil {
		slog.Error("TOTP replay check failed, failing closed", "user", username, "error", err)
		return true
	}
	return !ok
}

// SetSecondFactorIfUnset stores an encrypted TOTP secret only when the user
// exists, has none, and is still at generation gen (the one the enrollment was
// authorized under), reporting whether it was stored. A stale enrollment can
// therefore neither overwrite an enrolled TOTP, resurrect a deleted account,
// nor land after a credential reset revoked it.
func SetSecondFactorIfUnset(username, encryptedSecret, gen string) (bool, error) {
	err := pgx.BeginFunc(Ctx, PG, func(tx pgx.Tx) error {
		return enrollTOTP(Ctx, tx, username, gen, encryptedSecret)
	})
	if errors.Is(err, errEnrollmentIneligible) || errors.Is(err, authstate.ErrStaleGeneration) {
		return false, nil
	}
	return err == nil, err
}

// DisableTOTP removes a user's TOTP secret and recovery codes and revokes
// every session and pending login in one transaction, returning the new
// generation.
func DisableTOTP(username string) (string, error) {
	return RevokeAuth(username, func(tx pgx.Tx) error {
		if err := updateExactlyOne(tx, "UPDATE users SET totp_secret = '' WHERE username = $1", username); err != nil {
			return err
		}
		if _, err := tx.Exec(Ctx, "DELETE FROM recovery_codes WHERE username = $1", username); err != nil {
			return err
		}
		return requireSecondFactorLeft(tx, username)
	})
}

// ErrLastSecondFactor reports that a removal would leave the account without
// any second factor (TOTP or passkey).
var ErrLastSecondFactor = errors.New("cannot remove your last second factor")

// requireSecondFactorLeft fails with ErrLastSecondFactor when the user has
// neither TOTP nor a passkey left. RevokeAuth has already locked the user's
// generation row, so two concurrent removals are serialized and the second
// one sees the first one's result.
func requireSecondFactorLeft(tx pgx.Tx, username string) error {
	var left bool
	if err := tx.QueryRow(Ctx, `SELECT EXISTS (SELECT 1 FROM webauthn_credentials WHERE username = $1)
		OR EXISTS (SELECT 1 FROM users WHERE username = $1 AND totp_secret <> '')`, username).Scan(&left); err != nil {
		return err
	}
	if !left {
		return ErrLastSecondFactor
	}
	return nil
}

// ResetSecondFactors removes every second factor of a user (TOTP, recovery
// codes, passkeys) and revokes every session and pending login in one
// transaction, returning the new generation. A passkey logs in without
// password or TOTP, so one left in place would let whoever enrolled it (e.g.
// an attacker being evicted) straight back in.
func ResetSecondFactors(username string) (string, error) {
	return RevokeAuth(username, func(tx pgx.Tx) error {
		if err := updateExactlyOne(tx, "UPDATE users SET totp_secret = '' WHERE username = $1", username); err != nil {
			return err
		}
		if _, err := tx.Exec(Ctx, "DELETE FROM recovery_codes WHERE username = $1", username); err != nil {
			return err
		}
		_, err := tx.Exec(Ctx, "DELETE FROM webauthn_credentials WHERE username = $1", username)
		return err
	})
}

// recoveryCodeCount is how many single-use recovery codes are issued per batch.
const recoveryCodeCount = 10

// recoveryCodeBytes is the entropy per recovery code (80 bits).
const recoveryCodeBytes = 10

// normalizeRecoveryCode lowercases a code and strips separators.
func normalizeRecoveryCode(code string) string {
	norm := strings.ToLower(strings.TrimSpace(code))
	norm = strings.ReplaceAll(norm, "-", "")
	return strings.ReplaceAll(norm, " ", "")
}

// hashRecoveryCode keys the stored hash with a secret derived from
// SERVER_SECRET, so a database dump alone does not allow offline guessing of the
// codes. Only hashes are stored.
func hashRecoveryCode(code string) string {
	mac := hmac.New(sha256.New, deriveKey("rauth-recovery-codes"))
	mac.Write([]byte(normalizeRecoveryCode(code)))
	return hex.EncodeToString(mac.Sum(nil))
}

// legacyHashRecoveryCode is the unkeyed SHA-256 used before keyed hashes;
// codes issued under it remain redeemable until regenerated.
func legacyHashRecoveryCode(code string) string {
	sum := sha256.Sum256([]byte(normalizeRecoveryCode(code)))
	return hex.EncodeToString(sum[:])
}

// GenerateRecoveryCodes creates a fresh batch of single-use recovery codes,
// replacing any existing ones, and returns the plaintext codes for one-time display.
func GenerateRecoveryCodes(username string) ([]string, error) {
	codes := make([]string, 0, recoveryCodeCount)
	hashes := make([]string, 0, recoveryCodeCount)
	for i := 0; i < recoveryCodeCount; i++ {
		b := make([]byte, recoveryCodeBytes)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		raw := hex.EncodeToString(b) // 20 hex chars
		code := fmt.Sprintf("%s-%s-%s-%s", raw[:5], raw[5:10], raw[10:15], raw[15:])
		codes = append(codes, code)
		hashes = append(hashes, hashRecoveryCode(code))
	}

	err := pgx.BeginFunc(Ctx, PG, func(tx pgx.Tx) error {
		// Codes belong to an enrolled TOTP; the shared lock keeps a concurrent
		// DisableTOTP from leaving a fresh batch behind.
		var one int
		if err := tx.QueryRow(Ctx, "SELECT 1 FROM users WHERE username = $1 AND totp_secret <> '' FOR SHARE", username).Scan(&one); err != nil {
			if isNoRows(err) {
				return ErrTOTPNotEnabled
			}
			return err
		}
		if _, err := tx.Exec(Ctx, "DELETE FROM recovery_codes WHERE username = $1", username); err != nil {
			return err
		}
		_, err := tx.Exec(Ctx, "INSERT INTO recovery_codes (username, code_hash) SELECT $1, unnest($2::text[])", username, hashes)
		return err
	})
	if err != nil {
		return nil, err
	}
	return codes, nil
}

// ErrTOTPNotEnabled reports that the user has no TOTP secret.
var ErrTOTPNotEnabled = errors.New("TOTP is not enabled")

// ConsumeRecoveryCode atomically validates and consumes a recovery code,
// returning true only if it was present (and is now removed).
func ConsumeRecoveryCode(username, code string) bool {
	if strings.TrimSpace(code) == "" {
		return false
	}
	// The DELETE is atomic, so a code (keyed or legacy hash) can only be
	// consumed once even under concurrent submissions.
	tag, err := PG.Exec(Ctx, "DELETE FROM recovery_codes WHERE username = $1 AND code_hash IN ($2, $3)",
		username, hashRecoveryCode(code), legacyHashRecoveryCode(code))
	if err != nil {
		slog.Error("Failed to consume recovery code", "user", username, "error", err)
		return false
	}
	return tag.RowsAffected() > 0
}

// CountRecoveryCodes returns how many unused recovery codes remain.
func CountRecoveryCodes(username string) int64 {
	var n int64
	if err := PG.QueryRow(Ctx, "SELECT count(*) FROM recovery_codes WHERE username = $1", username).Scan(&n); err != nil {
		slog.Error("Failed to count recovery codes", "user", username, "error", err)
		return 0
	}
	return n
}

// ClearRecoveryCodes removes all recovery codes for a user (used when 2FA is disabled/reset).
func ClearRecoveryCodes(username string) {
	if _, err := PG.Exec(Ctx, "DELETE FROM recovery_codes WHERE username = $1", username); err != nil {
		slog.Error("Failed to clear recovery codes", "user", username, "error", err)
	}
}
