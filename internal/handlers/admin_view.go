package handlers

import (
	"rauth/internal/core"
	"sort"
	"strconv"
	"strings"
)

// AdminUserView is what the dashboard renders for a user. It deliberately
// omits the password hash and TOTP secret so the template can never leak them.
type AdminUserView struct {
	Username  string
	Email     string
	Groups    string
	GroupList []string // Groups split for chips
	IsAdmin   string
	Has2FA    bool
	CreatedAt int64
	Sessions  int
	LastSeen  int64 // newest successful sign-in, 0 = never
	Passkeys  int
	Stale     bool // last seen over 21 days ago
	Dormant   bool // no sign-in for 30 days (since creation if never)
}

const (
	staleAfter   = 21 * 24 * 3600
	dormantAfter = 30 * 24 * 3600
)

// applyUserActivity adds last-seen and passkey data to the user views.
func applyUserActivity(views []AdminUserView, activity map[string]core.UserActivity, now int64) {
	for i := range views {
		a := activity[views[i].Username]
		views[i].LastSeen, views[i].Passkeys = a.LastSeen, a.Passkeys
		views[i].Stale = a.LastSeen != 0 && now-a.LastSeen > staleAfter
		// Accounts created recently are not dormant just because nobody signed in yet.
		seen := max(a.LastSeen, views[i].CreatedAt)
		views[i].Dormant = now-seen > dormantAfter
	}
}

// AdminStats are the headline numbers on the dashboard overview.
type AdminStats struct {
	Users        int
	Admins       int
	With2FA      int
	Sessions     int
	OnlineUsers  int
	PublicRules  int
	FailedLogins int
}

// failedLoginActions are audit actions counted as failed sign-in attempts.
var failedLoginActions = map[string]bool{"LOGIN_FAILED": true, "2FA_FAILED": true}

// buildAdminView turns raw users, sessions and logs into sorted view models
// and overview stats. Sessions are sorted newest first, users by name.
func buildAdminView(users []core.User, sessions []map[string]string, logs []core.AuditLog, rules []BypassRuleView) ([]AdminUserView, AdminStats) {
	perUser := make(map[string]int, len(users))
	for _, s := range sessions {
		perUser[s["username"]]++
	}
	sort.SliceStable(sessions, func(i, j int) bool {
		a, _ := strconv.ParseInt(sessions[i]["created_at"], 10, 64)
		b, _ := strconv.ParseInt(sessions[j]["created_at"], 10, 64)
		return a > b
	})

	stats := AdminStats{Sessions: len(sessions), OnlineUsers: len(perUser)}
	views := make([]AdminUserView, 0, len(users))
	for _, u := range users {
		v := AdminUserView{
			Username:  u.Username,
			Email:     u.Email,
			Groups:    u.Groups,
			IsAdmin:   u.IsAdmin,
			Has2FA:    u.TwoFactor != "",
			CreatedAt: u.CreatedAt,
			Sessions:  perUser[u.Username],
		}
		for _, g := range strings.Split(u.Groups, ",") {
			if g = strings.TrimSpace(g); g != "" {
				v.GroupList = append(v.GroupList, g)
			}
		}
		if v.IsAdmin == "1" {
			stats.Admins++
		}
		if v.Has2FA {
			stats.With2FA++
		}
		views = append(views, v)
	}
	sort.Slice(views, func(i, j int) bool {
		return strings.ToLower(views[i].Username) < strings.ToLower(views[j].Username)
	})
	stats.Users = len(views)

	for _, r := range rules {
		if r.Allows() {
			stats.PublicRules++
		}
	}
	for _, l := range logs {
		if failedLoginActions[l.Action] {
			stats.FailedLogins++
		}
	}
	return views, stats
}
