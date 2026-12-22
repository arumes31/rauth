package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	burstWindow   = 5 * time.Minute
	burstCooldown = 30 * time.Minute
	// burstMaxIPs caps the tracked sources; the key is attacker-controlled.
	burstMaxIPs = 10000
)

type burstEntry struct {
	start, lastAlert time.Time
	count            int
}

// BurstDetector counts denials (blocked, rate_limited) per source IP in a fixed
// 5-minute window and reports when one IP exceeds the threshold, at most once
// per cooldown per IP.
type BurstDetector struct {
	mu        sync.Mutex
	threshold int
	ips       map[string]*burstEntry
	now       func() time.Time
	// Global cap so many attacking IPs cannot flood admins with alerts.
	alertsStart time.Time
	alerts      int
}

const burstMaxAlertsPerHour = 10

func NewBurstDetector(threshold int, now func() time.Time) *BurstDetector {
	return &BurstDetector{threshold: threshold, ips: map[string]*burstEntry{}, now: now}
}

// Observe returns the denial count when this event makes its source alert-worthy.
func (d *BurstDetector) Observe(e RequestEvent) (int, bool) {
	if e.Action != "blocked" && e.Action != "rate_limited" || e.Source == "" {
		return 0, false
	}
	now := d.now()
	// Replayed or delayed events must not raise alerts long after the fact.
	if !e.Time.IsZero() && e.Time.Before(now.Add(-burstWindow)) {
		return 0, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	entry := d.ips[e.Source]
	if entry == nil {
		if len(d.ips) >= burstMaxIPs {
			d.prune(now)
			if len(d.ips) >= burstMaxIPs && !d.evictLowest() {
				return 0, false
			}
		}
		entry = &burstEntry{start: now}
		d.ips[e.Source] = entry
	}
	if now.Sub(entry.start) >= burstWindow {
		entry.start, entry.count = now, 0
	}
	entry.count++
	if entry.count <= d.threshold || (!entry.lastAlert.IsZero() && now.Sub(entry.lastAlert) < burstCooldown) {
		return 0, false
	}
	if now.Sub(d.alertsStart) >= time.Hour {
		d.alertsStart, d.alerts = now, 0
	}
	if d.alerts >= burstMaxAlertsPerHour {
		return 0, false
	}
	d.alerts++
	entry.lastAlert = now
	return entry.count, true
}

// prune drops entries whose window and cooldown are both over.
func (d *BurstDetector) prune(now time.Time) {
	for ip, entry := range d.ips {
		if now.Sub(entry.start) >= burstWindow && (entry.lastAlert.IsZero() || now.Sub(entry.lastAlert) >= burstCooldown) {
			delete(d.ips, ip)
		}
	}
}

// evictLowest drops the non-alerted entry with the fewest denials, so a flood
// of one-off sources cannot stop new sources from being tracked. Alerted
// entries stay to keep their cooldown. It reports whether it freed a slot.
//
// shortcut: a linear scan per new source while the map is full; fine at
// burstMaxIPs entries, use a heap if the cap grows a lot.
func (d *BurstDetector) evictLowest() bool {
	victim, low := "", 0
	for ip, entry := range d.ips {
		if entry.lastAlert.IsZero() && (victim == "" || entry.count < low) {
			victim, low = ip, entry.count
		}
	}
	if victim == "" {
		return false
	}
	delete(d.ips, victim)
	return true
}

// ValidateWebhookURL accepts only absolute http(s) URLs.
func ValidateWebhookURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return errors.New("ALERT_WEBHOOK_URL must be an http(s) URL")
	}
	// shortcut: only literal IPs and well-known names are checked, not what a
	// hostname resolves to; add a dial-time check if admins are untrusted.
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "metadata.google.internal" {
		return errors.New("ALERT_WEBHOOK_URL must not point at loopback or metadata hosts")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			return errors.New("ALERT_WEBHOOK_URL must not point at loopback, link-local or metadata addresses")
		}
	}
	return nil
}

var alertHTTPClient = &http.Client{
	Timeout: 10 * time.Second,
	// A redirect could steer the alert to an address ValidateWebhookURL rejects.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// BurstAlertSink wraps a request-event sink with burst alerts. It returns sink
// unchanged when no alert channel (webhook or SMTP) is configured.
//
// shortcut: counts per node, so in a cluster a burst spread over several
// workers may stay under the threshold; move into the control's event ingest
// if cluster-wide counting is needed.
func BurstAlertSink(cfg *Config, sink func(RequestEvent)) func(RequestEvent) {
	webhook := cfg.AlertWebhookURL
	if webhook != "" {
		if err := ValidateWebhookURL(webhook); err != nil {
			slog.Warn("Burst alert webhook disabled", "error", err)
			webhook = ""
		}
	}
	if webhook == "" && cfg.SMTPHost == "" || cfg.AlertBurstThreshold <= 0 {
		return sink
	}
	detector := NewBurstDetector(cfg.AlertBurstThreshold, time.Now)
	return func(e RequestEvent) {
		sink(e)
		if count, ok := detector.Observe(e); ok {
			go sendBurstAlert(cfg, webhook, e, count)
		}
	}
}

func sendBurstAlert(cfg *Config, webhook string, e RequestEvent, count int) {
	slog.Warn("Denial burst from one IP", "ip", e.Source, "denials", count, "window", burstWindow.String())
	LogAudit("DENIAL_BURST", "", e.Source, map[string]interface{}{"denials": count, "action": e.Action, "reason": e.Reason})
	if webhook != "" {
		postBurstWebhook(webhook, e, count)
	}
	emailBurstAlert(cfg, e, count)
}

func postBurstWebhook(webhook string, e RequestEvent, count int) {
	body, _ := json.Marshal(map[string]interface{}{
		"event": "denial_burst", "ip": e.Source, "country": e.Country, "denials": count,
		"window_seconds": int(burstWindow.Seconds()), "last_action": e.Action, "last_reason": e.Reason,
		"time": time.Now().UTC().Format(time.RFC3339),
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhook, bytes.NewReader(body))
	if err != nil {
		slog.Warn("Burst alert webhook failed", "error", "invalid request")
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := alertHTTPClient.Do(req)
	if err != nil {
		// *url.Error repeats the URL, which may carry a token: log only the cause.
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		slog.Warn("Burst alert webhook failed", "error", err)
		return
	}
	// Drain a little so the connection can be reused.
	_, _ = io.CopyN(io.Discard, resp.Body, 4096)
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		slog.Warn("Burst alert webhook rejected", "status", resp.StatusCode)
	}
}

func emailBurstAlert(cfg *Config, e RequestEvent, count int) {
	if cfg.SMTPHost == "" || PG == nil {
		return
	}
	rows, err := PG.Query(Ctx, "SELECT username, email FROM users WHERE is_admin AND email <> ''")
	if err != nil {
		slog.Warn("Burst alert email skipped: cannot list administrators", "error", err)
		return
	}
	type admin struct{ name, email string }
	var admins []admin
	for rows.Next() {
		var a admin
		if err := rows.Scan(&a.name, &a.email); err != nil {
			rows.Close()
			slog.Warn("Burst alert email skipped: cannot list administrators", "error", err)
			return
		}
		admins = append(admins, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		slog.Warn("Burst alert email skipped: cannot list administrators", "error", err)
		return
	}
	body := fmt.Sprintf("<p>%d requests from <strong>%s</strong> (%s) were denied within %d minutes. Last action: %s %s.</p>",
		count, html.EscapeString(e.Source), html.EscapeString(e.Country), int(burstWindow.Minutes()),
		html.EscapeString(e.Action), html.EscapeString(e.Reason))
	for _, a := range admins {
		if err := SendEmail(a.email, "RAuth: denial burst from "+e.Source, body); err != nil {
			slog.Warn("Burst alert email failed", "user", a.name, "error", err)
		}
	}
}
