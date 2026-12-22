package core

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/bits"
	"strconv"
	"strings"
	"time"
)

// PowTTL is how long a login proof-of-work challenge stays valid.
const PowTTL = 10 * time.Minute

// powMaxBits bounds the difficulty a challenge may claim, so a bad config
// cannot ask browsers for minutes of work.
const powMaxBits = 26

var errPow = errors.New("invalid proof of work")

func powKey(secret string) []byte {
	k := sha256.Sum256([]byte("rauth-login-pow:" + secret))
	return k[:]
}

func powMAC(secret, body string) string {
	m := hmac.New(sha256.New, powKey(secret))
	m.Write([]byte(body))
	return hex.EncodeToString(m.Sum(nil))
}

// NewPowChallenge returns "bits.expiry.nonce.mac": the browser must find a
// counter so that sha256(challenge + ":" + counter) starts with bits zero bits.
func NewPowChallenge(secret string, difficulty int, now time.Time) string {
	difficulty = min(max(difficulty, 1), powMaxBits)
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	body := strconv.Itoa(difficulty) + "." + strconv.FormatInt(now.Add(PowTTL).Unix(), 10) + "." + hex.EncodeToString(nonce)
	return body + "." + powMAC(secret, body)
}

// VerifyPow checks the signature, expiry and work of a solved challenge and
// returns its nonce, which the caller must mark as used, and its difficulty.
func VerifyPow(secret, challenge, solution string, now time.Time) (string, int, error) {
	if len(challenge) > 128 { // NewPowChallenge output is ~110 bytes
		return "", 0, errPow
	}
	parts := strings.Split(challenge, ".")
	if len(parts) != 4 || len(solution) == 0 || len(solution) > 20 {
		return "", 0, errPow
	}
	body := parts[0] + "." + parts[1] + "." + parts[2]
	if !hmac.Equal([]byte(parts[3]), []byte(powMAC(secret, body))) {
		return "", 0, errPow
	}
	difficulty, err1 := strconv.Atoi(parts[0])
	expiry, err2 := strconv.ParseInt(parts[1], 10, 64)
	if err1 != nil || err2 != nil || now.Unix() > expiry {
		return "", 0, errPow
	}
	if _, err := strconv.ParseUint(solution, 10, 64); err != nil {
		return "", 0, errPow
	}
	if powZeroBits(sha256.Sum256([]byte(challenge+":"+solution))) < difficulty {
		return "", 0, errPow
	}
	return parts[2], difficulty, nil
}

func powZeroBits(h [32]byte) int {
	n := 0
	for _, b := range h {
		if b != 0 {
			return n + bits.LeadingZeros8(b)
		}
		n += 8
	}
	return n
}
