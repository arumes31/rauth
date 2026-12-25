package handlers

import (
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"rauth/internal/core"
	"strings"
	"time"

	"github.com/labstack/echo/v5"
)

// WAFChallengePath serves the WAF proof-of-work page. It sits under /_rauth/
// so it is reachable on every app host that already routes the SSO handoff,
// and on the rauth host itself.
const WAFChallengePath = "/_rauth/challenge"

// wafPowSecret separates WAF challenges from login challenges.
func (h *AuthHandler) wafPowSecret() string { return "waf:" + h.Cfg.ServerSecret }

// applyWAF runs the WAF for a forward-auth subrequest. done reports that the
// WAF answered the request; otherwise normal authorization continues.
func (h *AuthHandler) applyWAF(c *echo.Context, clientIP string) (done bool, err error) {
	resp := h.wafDecision(c, clientIP)
	return resp != errWAFContinue, resp
}

// errWAFContinue marks "no WAF response" so a nil from a written response is
// never mistaken for it.
var errWAFContinue = challengeError("continue")

func (h *AuthHandler) wafDecision(c *echo.Context, clientIP string) error {
	req := c.Request()
	// Forwarded host, URI and method are only meaningful from the proxy.
	if !h.Cfg.IsTrustedProxyPeer(req.RemoteAddr) || core.WAFExempt(h.Cfg, clientIP) || h.Cfg.IsTailscaleBypassSource(clientIP, req.RemoteAddr) {
		return errWAFContinue
	}
	wreq := core.WAFRequestFrom(h.Cfg, req)
	wreq.ClientIP, _ = netip.ParseAddr(clientIP)
	if wreq.Host == "" || core.WAFSkipsPath(wreq.URI) {
		return errWAFContinue
	}
	score := core.WAFScoreFor(req.Context(), wreq.Host)
	verdict, evalErr := core.EvaluateWAF(req.Context(), wreq)
	// Old links that hit a deny rule must not add up to a ban of a search engine.
	if verdict.Crawler {
		score.Enabled = false
	}
	if score.Enabled {
		// A counter outage skips the ban check: bans fail open.
		if banned, err := core.WAFBanned(clientIP); err == nil && banned {
			core.WAFDecisionsTotal.WithLabelValues("score", "ban_hit").Inc()
			return denyRequestPolicy(c, "waf_banned")
		}
	}
	if evalErr != nil {
		return h.wafFailure(c, verdict, evalErr)
	}
	if score.Enabled {
		if done, err := h.wafScore(c, clientIP, score, &verdict); done {
			return err
		}
	}
	for _, id := range verdict.Logged {
		core.WAFDecisionsTotal.WithLabelValues(id, "log").Inc()
		setWouldDeny(c, "waf_"+id)
	}
	if !verdict.Enforce {
		return errWAFContinue
	}
	if verdict.Action == core.WAFActionDeny {
		core.WAFDecisionsTotal.WithLabelValues(verdict.Rule, "deny").Inc()
		return denyRequestPolicy(c, "waf_"+verdict.Rule)
	}
	passed, err := core.WAFPassed(clientIP)
	if err != nil {
		return h.wafFailure(c, verdict, err)
	}
	if passed {
		core.WAFDecisionsTotal.WithLabelValues(verdict.Rule, "passed").Inc()
		return errWAFContinue
	}
	if err := core.MarkWAFChallenge(clientIP); err != nil {
		return h.wafFailure(c, verdict, err)
	}
	core.WAFDecisionsTotal.WithLabelValues(verdict.Rule, "challenge").Inc()
	c.Set("policy_reason", "waf_challenge_"+verdict.Rule)
	for _, name := range []string{"X-RAuth-User", "X-RAuth-Groups", "X-RAuth-Anonymous"} {
		c.Response().Header().Set(name, "")
	}
	c.Response().Header().Set("X-RAuth-Admin", "0")
	c.Response().Header().Set("X-RAuth-Challenge", "1")
	// 401 sends the browser through the proxy's login redirect, where the
	// login page and the SSO start hand it to the challenge first.
	return c.NoContent(http.StatusUnauthorized)
}

// wafFailure applies the host's fail mode when the WAF itself cannot decide.
func (h *AuthHandler) wafFailure(c *echo.Context, verdict core.WAFVerdict, err error) error {
	core.WAFDecisionsTotal.WithLabelValues(verdict.Rule, "error").Inc()
	if verdict.FailClosed {
		slog.Error("WAF unavailable, failing closed for host", "error", err)
		return denyRequestPolicy(c, "waf_unavailable")
	}
	slog.Warn("WAF unavailable, failing open", "error", err)
	return errWAFContinue
}

// wafScore adds the verdict's points and bans at the ban threshold (done). At
// the challenge threshold an otherwise clean request is challenged.
func (h *AuthHandler) wafScore(c *echo.Context, clientIP string, score core.WAFScore, verdict *core.WAFVerdict) (bool, error) {
	for _, hit := range verdict.Scored {
		// Static traits (a datacenter network, a fake crawler) count once per window.
		core.AddWAFScore(clientIP, hit.Points, "rule:"+hit.Rule)
		core.WAFDecisionsTotal.WithLabelValues(hit.Rule, "score").Inc()
	}
	var current float64
	switch {
	case verdict.Enforce && verdict.Action == core.WAFActionDeny:
		current = core.AddWAFScore(clientIP, core.WAFPointsDenyRule, "")
	case verdict.Enforce:
		// A client that solved the challenge is not punished again for it.
		// An outage (err) adds nothing either: the pass may well exist.
		if passed, err := core.WAFPassed(clientIP); err != nil || passed {
			current = core.WAFScoreOf(clientIP)
		} else {
			// Once per rule and window: a client that cannot solve (an API, a
			// polling app) or a page firing many subrequests must not reach a ban.
			current = core.AddWAFScore(clientIP, core.WAFPointsChallengeRule, "challenge:"+verdict.Rule)
		}
	default:
		current = core.WAFScoreOf(clientIP)
	}
	// The tolerance stops seconds of decay keeping 3 x 10 points under 30; the
	// challenge threshold stays exact so datacenter points alone never reach it.
	if current+0.5 >= float64(score.BanAt) {
		reason := verdict.Rule
		if reason == "" {
			reason = "score"
		}
		if _, err := core.BanWAFClient(clientIP, reason); err == nil {
			return true, denyRequestPolicy(c, "waf_banned")
		}
	}
	if !verdict.Enforce && current >= float64(score.ChallengeAt) {
		*verdict = core.WAFVerdict{Rule: "score", Action: core.WAFActionChallenge, Enforce: true, FailClosed: verdict.FailClosed, Logged: verdict.Logged}
	}
	return false, nil
}

// wafChallengeRedirect sends a client with an outstanding challenge to the
// challenge page, returning here afterwards. It reports whether it redirected.
func (h *AuthHandler) wafChallengeRedirect(c *echo.Context, back string) (bool, error) {
	if !core.WAFActive(c.Request().Context()) || !core.WAFChallengePending(c.RealIP()) {
		return false, nil
	}
	return true, c.Redirect(http.StatusFound, WAFChallengePath+"?rd="+url.QueryEscape(back))
}

// wafReturn accepts a local path, or an absolute URL the login redirect
// check accepts (an allowed host), never anything else.
func (h *AuthHandler) wafReturn(rd string) string {
	if wafBadReturnChar(rd) {
		return "/"
	}
	if strings.HasPrefix(rd, "http://") || strings.HasPrefix(rd, "https://") {
		u, err := url.Parse(rd)
		if err != nil || u.User != nil || !h.Cfg.IsAllowedHost(u.Hostname()) {
			return "/"
		}
		return u.String()
	}
	return wafLocalReturn(rd)
}

// Browsers drop tabs and newlines and read "\" as "/", so "/\t/evil" or
// "/\\evil" would leave the origin: refuse every control character and backslash.
func wafBadReturnChar(rd string) bool {
	return strings.ContainsFunc(rd, func(r rune) bool { return r < 0x20 || r == 0x7f || r == '\\' })
}

// wafLocalReturn accepts only a local path, never another origin.
func wafLocalReturn(rd string) string {
	if rd == "" || rd[0] != '/' || (len(rd) > 1 && (rd[1] == '/' || rd[1] == '\\')) || wafBadReturnChar(rd) {
		return "/"
	}
	return rd
}

// WAFChallenge shows (GET) and checks (POST) the WAF proof-of-work challenge.
func (h *AuthHandler) WAFChallenge(c *echo.Context) error {
	if !core.WAFActive(c.Request().Context()) {
		return c.NoContent(http.StatusNotFound)
	}
	ip := c.RealIP()
	rd := c.QueryParam("rd")
	if c.Request().Method == http.MethodPost {
		rd = c.FormValue("rd") // a hidden field keeps "&" inside rd intact
	}
	rd = h.wafReturn(rd)
	if c.Request().Method == http.MethodPost {
		// Only answers count against the bucket; showing the page is free.
		exceeded, _, err := core.ReserveRateLimitAttempt("waf_challenge:"+core.RateLimitIP(ip), 60, 600)
		if err != nil {
			return echo.NewHTTPError(http.StatusServiceUnavailable, "Challenge temporarily unavailable; retry later")
		}
		if exceeded {
			return echo.NewHTTPError(http.StatusTooManyRequests, "Too many attempts; retry later")
		}
		nonce, difficulty, err := core.VerifyPow(h.wafPowSecret(), c.FormValue("pow_challenge"), c.FormValue("pow_solution"), time.Now())
		if err == nil && difficulty < h.Cfg.WAFChallengeDifficulty {
			err = errChallengeTooEasy
		}
		if err == nil {
			fresh, stateErr := core.UseWAFNonce(nonce, core.PowTTL+time.Minute)
			if stateErr == nil && !fresh {
				err = errChallengeReplayed
			}
			if err == nil && stateErr == nil {
				stateErr = core.GrantWAFPass(ip, time.Duration(h.Cfg.WAFChallengePassMinutes)*time.Minute)
			}
			if err == nil {
				if stateErr != nil {
					// Redirecting back would only loop into another challenge.
					slog.Warn("WAF challenge state unavailable after a valid proof", "error", stateErr)
					return echo.NewHTTPError(http.StatusServiceUnavailable, "Challenge temporarily unavailable; retry later")
				}
				core.WAFDecisionsTotal.WithLabelValues("", "solved").Inc()
				return c.Redirect(http.StatusSeeOther, rd)
			}
		}
		slog.Warn("WAF challenge rejected", "ip", ip, "error", err)
	}
	return c.Render(http.StatusOK, "waf_challenge.html", map[string]any{
		"csrf": c.Get("csrf"),
		"pow":  core.NewPowChallenge(h.wafPowSecret(), h.Cfg.WAFChallengeDifficulty, time.Now()),
		"rd":   rd,
	})
}

type challengeError string

func (e challengeError) Error() string { return string(e) }

const (
	errChallengeTooEasy  challengeError = "challenge easier than required"
	errChallengeReplayed challengeError = "challenge replayed"
)
