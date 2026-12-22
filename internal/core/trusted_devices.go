package core

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"time"

	"github.com/google/uuid"
)

// TrustedDeviceTTL is how long "Remember this device" skips the second factor.
const TrustedDeviceTTL = 30 * 24 * time.Hour

// TrustedDeviceCookie holds the random token of a trusted browser.
const TrustedDeviceCookie = "rauth_trusted_device"

// TrustedDevice is one remembered browser as shown in the profile.
type TrustedDevice struct {
	ID         string
	Label      string
	CreatedIP  string
	CreatedAt  time.Time
	LastUsedAt *time.Time
	ExpiresAt  time.Time
}

func trustedTokenHash(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// CreateTrustedDevice stores a new trusted device for username at generation
// gen and returns the cookie token. Only the token's hash is stored.
func CreateTrustedDevice(username, gen, label, ip string) (string, error) {
	generation, err := strconv.ParseInt(gen, 10, 64)
	if err != nil || generation < 0 {
		return "", err
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	token := hex.EncodeToString(b)
	if r := []rune(label); len(r) > 200 {
		label = string(r[:200])
	}
	ctx, cancel := context.WithTimeout(Ctx, 3*time.Second)
	defer cancel()
	_, err = PG.Exec(ctx, `INSERT INTO trusted_devices (token_hash, id, username, auth_gen, label, created_ip, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, now()+make_interval(secs => $7))`,
		trustedTokenHash(token), uuid.New(), username, generation, label, ip, TrustedDeviceTTL.Seconds())
	if err != nil {
		return "", err
	}
	return token, nil
}

// TrustedDeviceValid reports whether token is a live trusted device of
// username: not expired and issued at the user's current auth generation.
// Any error counts as not trusted, so the second factor is asked for.
func TrustedDeviceValid(token, username string) bool {
	if len(token) != 64 || username == "" {
		return false
	}
	gen, err := AuthGeneration(username)
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(Ctx, 3*time.Second)
	defer cancel()
	tag, err := PG.Exec(ctx, `UPDATE trusted_devices SET last_used_at = now()
		WHERE token_hash = $1 AND username = $2 AND auth_gen = $3 AND expires_at > now()`,
		trustedTokenHash(token), username, gen)
	return err == nil && tag.RowsAffected() == 1
}

// ListTrustedDevices returns the user's live trusted devices, newest first.
func ListTrustedDevices(username string) ([]TrustedDevice, error) {
	gen, err := AuthGeneration(username)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(Ctx, 3*time.Second)
	defer cancel()
	rows, err := PG.Query(ctx, `SELECT id::text, label, created_ip, created_at, last_used_at, expires_at
		FROM trusted_devices WHERE username = $1 AND auth_gen = $2 AND expires_at > now()
		ORDER BY created_at DESC LIMIT 50`, username, gen)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TrustedDevice
	for rows.Next() {
		var d TrustedDevice
		if err := rows.Scan(&d.ID, &d.Label, &d.CreatedIP, &d.CreatedAt, &d.LastUsedAt, &d.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// RevokeTrustedDevice deletes one of the user's trusted devices by id.
func RevokeTrustedDevice(username, id string) (bool, error) {
	if _, err := uuid.Parse(id); err != nil {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(Ctx, 3*time.Second)
	defer cancel()
	tag, err := PG.Exec(ctx, `DELETE FROM trusted_devices WHERE username = $1 AND id = $2`, username, id)
	return tag.RowsAffected() == 1, err
}

// PruneTrustedDevices removes expired rows and rows from an older auth
// generation; both can never be valid again.
func PruneTrustedDevices() {
	ctx, cancel := context.WithTimeout(Ctx, 10*time.Second)
	defer cancel()
	_, _ = PG.Exec(ctx, `DELETE FROM trusted_devices t WHERE t.expires_at <= now()
		OR t.auth_gen <> COALESCE((SELECT gen FROM auth_generations g WHERE g.username = t.username), 0)`)
}
