package core

import (
	"crypto/sha256"
	"strconv"
	"testing"
	"time"
)

func solvePow(challenge string, difficulty int) string {
	for i := 0; ; i++ {
		s := strconv.Itoa(i)
		if powZeroBits(sha256.Sum256([]byte(challenge+":"+s))) >= difficulty {
			return s
		}
	}
}

func TestPow(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	ch := NewPowChallenge("secret", 8, now)
	sol := solvePow(ch, 8)

	if _, _, err := VerifyPow("secret", ch, sol, now); err != nil {
		t.Fatalf("valid solution rejected: %v", err)
	}
	if _, _, err := VerifyPow("other", ch, sol, now); err == nil {
		t.Fatal("wrong secret accepted")
	}
	if _, _, err := VerifyPow("secret", ch, sol, now.Add(PowTTL+time.Second)); err == nil {
		t.Fatal("expired challenge accepted")
	}
	if _, _, err := VerifyPow("secret", "1"+ch[1:], sol, now); err == nil {
		t.Fatal("tampered difficulty accepted")
	}
	for _, bad := range []string{"", "-1", "abc", "123456789012345678901"} {
		if _, _, err := VerifyPow("secret", ch, bad, now); err == nil {
			t.Fatalf("bad solution %q accepted", bad)
		}
	}
	// A counter that misses the target fails.
	for i := 0; ; i++ {
		s := strconv.Itoa(i)
		if powZeroBits(sha256.Sum256([]byte(ch+":"+s))) < 8 {
			if _, _, err := VerifyPow("secret", ch, s, now); err == nil {
				t.Fatal("insufficient work accepted")
			}
			break
		}
	}
}
