package handlers

import (
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/labstack/echo/v5"

	"rauth/internal/core"
)

// auditRanges are the time windows the audit panel offers.
var auditRanges = []struct {
	Key string
	Dur time.Duration
}{{"1h", time.Hour}, {"24h", 24 * time.Hour}, {"7d", 7 * 24 * time.Hour}, {"30d", 30 * 24 * time.Hour}}

// auditActionChips map the panel's event-group chips to action prefixes.
var auditActionChips = []struct{ Label, Prefix string }{
	{"Admin", "ADMIN_"},
	{"Public access", "ADMIN_BYPASS_"},
	{"IP feeds", "ADMIN_IP_FEED_"},
	{"Sign-ins", "LOGIN_"},
	{"Two-factor", "2FA_"},
	{"Passkeys", "PASSKEY_"},
}

var auditActionPrefix = regexp.MustCompile(`^[A-Z0-9_]{1,64}$`)

// AuditChip is a filter link; Href keeps the other active filters.
type AuditChip struct {
	Label  string
	Href   string
	Active bool
}

// AuditQuery is the audit panel's filter state, read from the URL so a
// filtered view can be shared as a link.
type AuditQuery struct {
	Actor, Action, Range string
	ActionChips          []AuditChip
	RangeChips           []AuditChip
}

// Active reports whether any server-side filter is set.
func (q AuditQuery) Active() bool { return q.Actor != "" || q.Action != "" || q.Range != "" }

// href links to the management page with the given filters, on the audit
// section (the hash selects the section, the query carries the filters).
func (q AuditQuery) href(actor, action, rng string) string {
	v := url.Values{}
	for k, val := range map[string]string{"audit_actor": actor, "audit_action": action, "audit_range": rng} {
		if val != "" {
			v.Set(k, val)
		}
	}
	if len(v) == 0 {
		return "/rauthmgmt#audit"
	}
	return "/rauthmgmt?" + v.Encode() + "#audit"
}

// parseAuditFilter reads audit_actor, audit_action (an action prefix) and
// audit_range; invalid values are ignored.
func parseAuditFilter(c *echo.Context, now time.Time) (core.AuditFilter, AuditQuery) {
	var f core.AuditFilter
	var q AuditQuery
	if a := strings.TrimSpace(c.QueryParam("audit_actor")); a != "" && len(a) <= 128 {
		f.Actor, q.Actor = a, a
	}
	if a := c.QueryParam("audit_action"); auditActionPrefix.MatchString(a) {
		f.ActionPrefix, q.Action = a, a
	}
	r := c.QueryParam("audit_range")
	for _, ar := range auditRanges {
		if ar.Key == r {
			f.Since, q.Range = now.Add(-ar.Dur).Unix(), r
		}
	}
	q.ActionChips = append(q.ActionChips, AuditChip{"All events", q.href(q.Actor, "", q.Range), q.Action == ""})
	for _, ch := range auditActionChips {
		q.ActionChips = append(q.ActionChips, AuditChip{ch.Label, q.href(q.Actor, ch.Prefix, q.Range), q.Action == ch.Prefix})
	}
	q.RangeChips = append(q.RangeChips, AuditChip{"Any time", q.href(q.Actor, q.Action, ""), q.Range == ""})
	for _, ar := range auditRanges {
		q.RangeChips = append(q.RangeChips, AuditChip{"Last " + ar.Key, q.href(q.Actor, q.Action, ar.Key), q.Range == ar.Key})
	}
	return f, q
}
