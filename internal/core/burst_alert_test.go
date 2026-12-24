package core

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBurstDetector(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	d := NewBurstDetector(3, func() time.Time { return now })
	deny := func(ip string) (int, bool) {
		return d.Observe(RequestEvent{Source: ip, Action: "blocked", Time: now})
	}

	// Allowed and login prompts never count.
	for range 10 {
		_, ok := d.Observe(RequestEvent{Source: "1.1.1.1", Action: "login_required", Time: now})
		assert.False(t, ok)
	}
	for range 3 {
		_, ok := deny("1.1.1.1")
		assert.False(t, ok, "at the threshold")
	}
	n, ok := deny("1.1.1.1")
	assert.True(t, ok)
	assert.Equal(t, 4, n)

	// Cooldown: further denials and a new window stay quiet.
	_, ok = deny("1.1.1.1")
	assert.False(t, ok)
	now = now.Add(burstWindow)
	for range 5 {
		_, ok = deny("1.1.1.1")
		assert.False(t, ok, "still in cooldown")
	}
	// After the cooldown a new burst alerts again.
	now = now.Add(burstCooldown)
	for range 3 {
		deny("1.1.1.1")
	}
	_, ok = deny("1.1.1.1")
	assert.True(t, ok)

	// Window reset: slow denials never alert.
	for range 10 {
		_, ok = deny("2.2.2.2")
		now = now.Add(burstWindow / 2)
		_, ok2 := deny("2.2.2.2")
		now = now.Add(burstWindow / 2)
		assert.False(t, ok || ok2)
	}

	// Stale (replayed) events are ignored.
	for range 10 {
		_, ok = d.Observe(RequestEvent{Source: "3.3.3.3", Action: "rate_limited", Time: now.Add(-time.Hour)})
		assert.False(t, ok)
	}
}

func TestBurstDetectorCap(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	d := NewBurstDetector(1, func() time.Time { return now })
	for i := range burstMaxIPs + 5 {
		d.Observe(RequestEvent{Source: strconv.Itoa(i), Action: "blocked", Time: now})
	}
	assert.LessOrEqual(t, len(d.ips), burstMaxIPs)
	// Expired entries make room again.
	now = now.Add(burstWindow + burstCooldown)
	d.Observe(RequestEvent{Source: "new", Action: "blocked", Time: now})
	assert.Contains(t, d.ips, "new")
}

func TestValidateWebhookURL(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://hooks.example.com/x": true, "http://10.0.0.1:8080/a": true,
		"ftp://example.com": false, "javascript:alert(1)": false, "https://": false, "/relative": false, "": false,
		"http://:8080/x": false, "http://127.0.0.1/x": false, "http://localhost:9/x": false,
		"http://169.254.169.254/latest": false, "http://[fe80::1]/x": false, "http://[::1]/x": false,
	} {
		assert.Equal(t, ok, ValidateWebhookURL(raw) == nil, raw)
	}
}

func TestPostBurstWebhook(t *testing.T) {
	got := make(chan map[string]any, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
		got <- body
	}))
	defer srv.Close()
	postBurstWebhook(srv.URL, RequestEvent{Source: "203.0.113.9", Country: "NL", Action: "blocked"}, 42)
	body := <-got
	require.Equal(t, "denial_burst", body["event"])
	assert.Equal(t, "203.0.113.9", body["ip"])
	assert.EqualValues(t, 42, body["denials"])
}

func TestBurstDetectorGlobalCap(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	d := NewBurstDetector(1, func() time.Time { return now })
	alerts := 0
	for ip := 0; ip < 50; ip++ {
		for i := 0; i < 3; i++ {
			if _, ok := d.Observe(RequestEvent{Action: "blocked", Source: fmt.Sprintf("198.51.100.%d", ip)}); ok {
				alerts++
			}
		}
	}
	if alerts != burstMaxAlertsPerHour {
		t.Fatalf("alerts = %d, want %d", alerts, burstMaxAlertsPerHour)
	}
	now = now.Add(time.Hour)
	if _, ok := d.Observe(RequestEvent{Action: "blocked", Source: "203.0.113.9"}); ok {
		t.Fatal("a single event must not alert at threshold 1")
	}
	if _, ok := d.Observe(RequestEvent{Action: "blocked", Source: "203.0.113.9"}); !ok {
		t.Fatal("the cap must reset after an hour")
	}
}

func TestBurstDetectorEvictsLowest(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	d := NewBurstDetector(100, func() time.Time { return now })
	for i := range burstMaxIPs {
		d.Observe(RequestEvent{Source: strconv.Itoa(i), Action: "blocked", Time: now})
	}
	d.Observe(RequestEvent{Source: "0", Action: "blocked", Time: now})
	// Full and nothing expired: a new source evicts a one-off entry, not "0".
	d.Observe(RequestEvent{Source: "new", Action: "blocked", Time: now})
	assert.Contains(t, d.ips, "new")
	assert.Contains(t, d.ips, "0")
	assert.Len(t, d.ips, burstMaxIPs)
}
