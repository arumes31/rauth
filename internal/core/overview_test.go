package core

import (
	"context"
	"testing"
	"time"
)

func TestDailyFailedLogins(t *testing.T) {
	setupPG(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	insert := func(at time.Time, action string) {
		if _, err := PG.Exec(ctx, `INSERT INTO audit_logs (ts, action, username, ip, details) VALUES ($1, $2, 'u', '1.2.3.4', '{}')`, at.Unix(), action); err != nil {
			t.Fatal(err)
		}
	}
	insert(now, "LOGIN_FAILED")
	insert(now.Add(-11*time.Hour), "2FA_FAILED")                     // today, 01:00 UTC
	insert(now.Add(-13*time.Hour), "LOGIN_FAILED")                   // yesterday, 23:00 UTC
	insert(now.AddDate(0, 0, -6).Add(-11*time.Hour), "LOGIN_FAILED") // first day shown
	insert(now.AddDate(0, 0, -7), "LOGIN_FAILED")                    // too old
	insert(now, "LOGIN_SUCCESS")                                     // not a failure
	got, err := DailyFailedLogins(ctx, 7, now)
	if err != nil {
		t.Fatal(err)
	}
	want := []int{1, 0, 0, 0, 0, 1, 2}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}
