package handlers

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"time"

	"rauth/internal/core"
	"rauth/internal/eventstore"

	"github.com/labstack/echo/v5"
)

// Headline is the one-sentence summary of today's request decisions.
type Headline struct {
	Total     uint64
	AllowRate int // percent of decisions in the last 24h that let the request through
	Change    int // percentage points against the 24h before; meaningful only when HasPrior
	HasPrior  bool
}

// SparkBar is one day of the failed sign-in sparkline.
type SparkBar struct {
	Day    string
	Count  int
	Height int // percent of the busiest day
}

// ClusterTile is the overview summary of the HA cluster health report.
type ClusterTile struct {
	Available     bool
	Quorum        bool
	HealthyVoters int
	State         string
}

// allowedActions are request decisions that let the request reach the app.
var allowedActions = map[string]bool{"authenticated": true, "bypass": true}

// buildHeadline splits a 7-day traffic timeline into the last 24 hours and
// the 24 hours before. It returns nil when nothing was decided today.
func buildHeadline(points []eventstore.TrafficPoint, now time.Time, bucket time.Duration) *Headline {
	// Points are bucket starts, so the windows are snapped to bucket boundaries.
	dayAgo, twoDaysAgo := now.Add(-24*time.Hour).Truncate(bucket), now.Add(-48*time.Hour).Truncate(bucket)
	var total, allowed, prevTotal, prevAllowed uint64
	for _, p := range points {
		switch {
		case !p.Time.Before(dayAgo):
			total += p.Count
			if allowedActions[p.Action] {
				allowed += p.Count
			}
		case !p.Time.Before(twoDaysAgo):
			prevTotal += p.Count
			if allowedActions[p.Action] {
				prevAllowed += p.Count
			}
		}
	}
	if total == 0 {
		return nil
	}
	h := &Headline{Total: total, AllowRate: int(math.Round(float64(allowed) * 100 / float64(total)))}
	if prevTotal > 0 {
		h.HasPrior = true
		h.Change = h.AllowRate - int(math.Round(float64(prevAllowed)*100/float64(prevTotal)))
	}
	return h
}

// buildSparkline labels daily counts (oldest first, ending today) and scales them.
func buildSparkline(counts []int, now time.Time) []SparkBar {
	peak := 0
	for _, n := range counts {
		peak = max(peak, n)
	}
	bars := make([]SparkBar, len(counts))
	for i, n := range counts {
		bars[i] = SparkBar{Day: now.UTC().AddDate(0, 0, i-len(counts)+1).Format("Mon 2 Jan"), Count: n}
		if peak > 0 {
			bars[i].Height = n * 100 / peak
			if n > 0 {
				bars[i].Height = max(4, bars[i].Height)
			}
		}
	}
	return bars
}

// overviewData gathers the optional overview tiles. Each lookup is bounded and
// a failure only hides its tile; the dashboard itself never fails on them.
func (h *AdminHandler) overviewData(c *echo.Context) map[string]any {
	out := map[string]any{"smtp_configured": h.Cfg.SMTPHost != ""}
	now := time.Now()

	if source, ok := h.statsSource(); ok {
		// Own budget, so a slow stats store cannot starve the lookups below.
		statsCtx, cancelStats := context.WithTimeout(c.Request().Context(), time.Second)
		snap, err := source.Statistics(statsCtx, eventstore.StatsQuery{Range: "7d"})
		cancelStats()
		if err == nil {
			if hl := buildHeadline(snap.Timeline, now, time.Duration(snap.BucketSeconds)*time.Second); hl != nil {
				out["headline"] = hl
			}
		}
	}
	ctx, cancel := context.WithTimeout(c.Request().Context(), time.Second)
	defer cancel()
	if n, err := core.CountUsersWithPasskeys(ctx); err == nil {
		out["passkey_users"] = n
		out["passkey_known"] = true
	} else {
		slog.Error("Failed to count passkey users", "error", err)
	}
	if days, err := core.DailyFailedLogins(ctx, 7, now); err == nil {
		out["failed_spark"] = buildSparkline(days, now)
	} else {
		slog.Error("Failed to count failed sign-ins per day", "error", err)
	}
	if h.ReadHAStatus != nil && h.ReadPolicyStatus != nil {
		if v := h.ReadHAStatus(); v.Configured {
			out["cluster_tile"] = ClusterTile{Available: v.Available && !v.Stale, Quorum: v.QuorumAvailable, HealthyVoters: v.HealthyVoters, State: v.State}
		}
	}
	if h.ReadPolicyStatus != nil {
		if nodes, err := core.ExpiringClusterNodes(ctx, 14*24*time.Hour); err == nil {
			out["expiring_nodes"] = nodes
		} else {
			slog.Error("Failed to list expiring cluster nodes", "error", err)
		}
	}
	return out
}

// Remind2FA emails a user without two-factor authentication a setup reminder.
func (h *AdminHandler) Remind2FA(c *echo.Context) error {
	target := strings.TrimSpace(c.FormValue("username"))
	if err := core.ValidateUsername(target); err != nil {
		return remindError(c, "reminder_no_user")
	}
	if h.Cfg.SMTPHost == "" {
		return remindError(c, "reminder_no_smtp")
	}
	u, err := core.GetUser(target)
	if errors.Is(err, core.ErrUserNotFound) {
		return remindError(c, "reminder_no_user")
	} else if err != nil {
		slog.Error("Failed to load user for 2FA reminder", "user", target, "error", err)
		return remindError(c, "reminder_failed")
	}
	if u.TwoFactor != "" {
		return remindError(c, "reminder_has_2fa")
	}
	if u.Email == "" {
		return remindError(c, "reminder_no_email")
	}
	admin := c.Get("username").(string)
	// One reminder per user per hour, and a cap per admin, so the button cannot spam inboxes.
	// The admin cap goes first, so a capped admin does not use up the target's slot.
	if !core.CheckRateLimit("remind_2fa_admin:"+admin, 20, 3600) || !core.CheckRateLimit("remind_2fa:"+target, 1, 3600) {
		return remindError(c, "reminder_recent")
	}
	if err := core.Send2FASetupReminder(u.Email, target); err != nil {
		slog.Error("Failed to send 2FA reminder", "user", target, "error", err)
		core.ResetRateLimit("remind_2fa:" + target) // a failed send must not block a retry for an hour
		return remindError(c, "reminder_failed")
	}
	core.LogAudit("ADMIN_REMIND_2FA", admin, c.RealIP(), map[string]interface{}{"target": target})
	return c.Redirect(http.StatusFound, "/rauthmgmt?success=2fa_reminder_sent")
}

// remindError sends the admin back to the overview with a message, instead of
// a bare error page: the reminder button is a plain form post.
func remindError(c *echo.Context, key string) error {
	return c.Redirect(http.StatusFound, "/rauthmgmt?error="+key+"#overview")
}

// AbsChange is the size of Change, for "down N points" wording.
func (h Headline) AbsChange() int {
	if h.Change < 0 {
		return -h.Change
	}
	return h.Change
}
