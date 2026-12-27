package handlers

import (
	"crypto/sha256"
	"encoding/hex"
	"math/bits"
	"net/http"
	"net/url"
	"rauth/internal/core"
	"strconv"
	"testing"
	"time"

	"github.com/labstack/echo/v5"
	"github.com/stretchr/testify/require"
)

func wafTestConfig(t *testing.T, enable map[string]string) *core.Config {
	t.Helper()
	cfg := setupSQLRuntimeTest(t)
	cfg.WAFChallengeDifficulty = 8
	cfg.WAFChallengePassMinutes = 60
	t.Cleanup(func() {
		_, _ = core.PG.Exec(core.Ctx, "DELETE FROM waf_settings")
		_, _ = core.PG.Exec(core.Ctx, "DELETE FROM ip_feeds WHERE name LIKE 'WAF: %'")
		_ = core.ReloadWAF(core.Ctx)
		_ = core.ReloadIPFeeds(core.Ctx)
	})
	w := core.DefaultWAFConfig()
	for i := range w.Rules {
		if action, ok := enable[w.Rules[i].ID]; ok {
			w.Rules[i].Enabled, w.Rules[i].Action = true, action
		}
	}
	_, err := core.SaveWAFConfig(core.Ctx, w, "test")
	require.NoError(t, err)
	return cfg
}

// wafValidate sends a forward-auth subrequest from a trusted proxy for client.
func wafValidate(t *testing.T, h *AuthHandler, client, uri string) (int, http.Header) {
	t.Helper()
	return wafValidateAs(t, h, client, uri, "Mozilla/5.0 Firefox/140.0")
}

func wafValidateAs(t *testing.T, h *AuthHandler, client, uri, agent string) (int, http.Header) {
	t.Helper()
	c, rec := createTestContext(echo.New(), http.MethodGet, "/rauthvalidate", nil)
	c.Request().RemoteAddr = "10.0.0.2:5555"
	c.Request().Header.Set("X-Real-IP", client)
	c.Request().Header.Set("X-Forwarded-Host", "app.example.com")
	c.Request().Header.Set("X-Forwarded-Uri", uri)
	c.Request().Header.Set("User-Agent", agent)
	c.Request().Header.Set("Accept-Language", "en")
	require.NoError(t, h.Validate(c))
	return rec.Code, rec.Header()
}

func solveWAF(challenge string, need int) string {
	for i := 0; ; i++ {
		sum := sha256.Sum256([]byte(challenge + ":" + strconv.Itoa(i)))
		zero := 0
		for _, b := range sum {
			if b != 0 {
				zero += bits.LeadingZeros8(b)
				break
			}
			zero += 8
		}
		if zero >= need {
			return strconv.Itoa(i)
		}
	}
}

func TestWAFChallengeFlow(t *testing.T) {
	cfg := wafTestConfig(t, map[string]string{"scanner-paths": core.WAFActionChallenge})
	cfg.TrustXRealIP = true
	cfg.AllowedHosts = []string{"app.example.com"}
	h := &AuthHandler{Cfg: cfg}
	const client = "203.0.113.77"

	code, hdr := wafValidate(t, h, client, "/.env")
	require.Equal(t, http.StatusUnauthorized, code)
	require.Equal(t, "1", hdr.Get("X-RAuth-Challenge"))

	// A normal page from the same client is not challenged.
	code, hdr = wafValidate(t, h, client, "/index.html")
	require.Equal(t, http.StatusUnauthorized, code)
	require.Empty(t, hdr.Get("X-RAuth-Challenge"))

	// Private clients are exempt.
	code, hdr = wafValidate(t, h, "192.168.5.5", "/.env")
	require.Empty(t, hdr.Get("X-RAuth-Challenge"), code)

	// The login page sends the challenged client to the challenge first.
	e := echo.New()
	e.Renderer = &mockRenderer{}
	c, rec := createTestContext(e, http.MethodGet, "/rauthlogin?rd=https%3A%2F%2Fapp.example.com%2F", nil)
	c.Request().Header.Set("X-Real-IP", client)
	c.Request().RemoteAddr = "10.0.0.2:5555"
	require.NoError(t, h.Login(c))
	require.Equal(t, http.StatusFound, rec.Code)
	loc := rec.Header().Get("Location")
	require.Equal(t, WAFChallengePath+"?rd="+url.QueryEscape("https://app.example.com/"), loc, "returns straight to the app")

	// A wrong answer keeps the challenge; a right one grants the pass.
	renderer := &mockRenderer{}
	e.Renderer = renderer
	c, _ = createTestContext(e, http.MethodGet, loc, nil)
	c.Request().Header.Set("X-Real-IP", client)
	c.Request().RemoteAddr = "10.0.0.2:5555"
	require.NoError(t, h.WAFChallenge(c))
	challenge := renderer.LastData.(map[string]any)["pow"].(string)
	rd, _ := url.Parse(loc)

	post := func(solution string) (int, string) {
		form := url.Values{"pow_challenge": {challenge}, "pow_solution": {solution}, "rd": {rd.Query().Get("rd")}}
		c, rec := createTestContext(e, http.MethodPost, WAFChallengePath, form)
		c.Request().Header.Set("X-Real-IP", client)
		c.Request().RemoteAddr = "10.0.0.2:5555"
		require.NoError(t, h.WAFChallenge(c))
		return rec.Code, rec.Header().Get("Location")
	}
	wrong := "0"
	for n := 0; ; n++ { // a counter whose hash misses the difficulty, whatever the nonce
		wrong = strconv.Itoa(n)
		if _, _, err := core.VerifyPow("waf:"+cfg.ServerSecret, challenge, wrong, time.Now()); err != nil {
			break
		}
	}
	code, _ = post(wrong)
	require.Equal(t, http.StatusOK, code, "a wrong answer renders the page again")
	easy := core.NewPowChallenge("waf:"+cfg.ServerSecret, cfg.WAFChallengeDifficulty-1, time.Now())
	saved := challenge
	challenge = easy
	code, _ = post(solveWAF(easy, cfg.WAFChallengeDifficulty-1))
	require.Equal(t, http.StatusOK, code, "an easier challenge is refused")
	challenge = saved
	code, back := post(solveWAF(challenge, cfg.WAFChallengeDifficulty))
	require.Equal(t, http.StatusSeeOther, code)
	require.Equal(t, "https://app.example.com/", back)
	replayed, _ := post(solveWAF(challenge, cfg.WAFChallengeDifficulty))
	require.Equal(t, http.StatusOK, replayed, "a used challenge cannot be replayed")

	// The pass holds: the trap path now continues to normal sign-in checks.
	code, hdr = wafValidate(t, h, client, "/.env")
	require.Equal(t, http.StatusUnauthorized, code)
	require.Empty(t, hdr.Get("X-RAuth-Challenge"))
	require.False(t, core.WAFChallengePending(client))
}

func TestSSOStartReturnsToThePageAfterChallenge(t *testing.T) {
	cfg := wafTestConfig(t, map[string]string{"scanner-paths": core.WAFActionChallenge})
	cfg.TrustXRealIP = true
	cfg.SSOCanonicalOrigin = "https://auth.example.com"
	cfg.WebAuthnOrigins = []string{cfg.SSOCanonicalOrigin}
	cfg.SSOApplicationOrigins = []string{"https://app.example.com"}
	require.NoError(t, cfg.ValidateSSO())
	h := &AuthHandler{Cfg: cfg}
	const client, page = "203.0.113.78", "/repo/x?a=1&b=2"
	_, hdr := wafValidate(t, h, client, "/.env")
	require.Equal(t, "1", hdr.Get("X-RAuth-Challenge"))

	c, rec := ssoHTTPContext(echo.New(), http.MethodGet, cfg.SSOApplicationOrigins[0], "/_rauth/start")
	c.Request().RemoteAddr = "10.0.0.2:5555"
	c.Request().Header.Set("X-Real-IP", client)
	c.Request().Header.Set("X-RAuth-Return-URI", page)
	require.NoError(t, h.SSOStart(c))
	require.Equal(t, http.StatusFound, rec.Code)
	require.Equal(t, WAFChallengePath+"?rd="+url.QueryEscape(page), rec.Header().Get("Location"))
}

func TestWAFDenyAndChallengeReturnTarget(t *testing.T) {
	cfg := wafTestConfig(t, map[string]string{"scanner-agents": core.WAFActionDeny})
	cfg.TrustXRealIP = true
	h := &AuthHandler{Cfg: cfg}
	c, rec := createTestContext(echo.New(), http.MethodGet, "/rauthvalidate", nil)
	c.Request().RemoteAddr = "10.0.0.2:5555"
	c.Request().Header.Set("X-Real-IP", "203.0.113.78")
	c.Request().Header.Set("X-Forwarded-Host", "app.example.com")
	c.Request().Header.Set("X-Forwarded-Uri", "/")
	c.Request().Header.Set("User-Agent", "sqlmap/1.8")
	require.NoError(t, h.Validate(c))
	require.Equal(t, http.StatusForbidden, rec.Code)

	cfg.AllowedHosts = []string{"app.example.com"}
	for in, want := range map[string]string{"https://app.example.com/x?a=1&b=2": "https://app.example.com/x?a=1&b=2", "https://evil.example/": "/", "https://app.example.com/\\x": "/", "/x?y=1": "/x?y=1", "//evil.example": "/", "/\\evil": "/", "": "/", "/\t/evil.example": "/", "/a\\..\\b": "/", "/x\x01": "/", "/_rauth/start?rd=%2Fapp": "/_rauth/start?rd=%2Fapp"} {
		require.Equal(t, want, h.wafReturn(in), in)
	}
}

func TestWAFSaveSyncsPresetFeeds(t *testing.T) {
	wafTestConfig(t, nil)
	enabled := map[string]bool{}
	rows, err := core.PG.Query(core.Ctx, "SELECT name, enabled FROM ip_feeds WHERE name LIKE 'WAF: %'")
	require.NoError(t, err)
	for rows.Next() {
		var name string
		var on bool
		require.NoError(t, rows.Scan(&name, &on))
		enabled[name] = on
	}
	require.NoError(t, rows.Err())
	require.Len(t, enabled, 9)
	require.NotContains(t, enabled, "WAF: Vetter attackers")
	require.True(t, enabled["WAF: Spamhaus DROP IPv4"] && enabled["WAF: Spamhaus DROP IPv6"] && enabled["WAF: FireHOL level 1"] && enabled["WAF: Datacenter IPv4 (X4BNet)"])
	require.False(t, enabled["WAF: Tor exit nodes"] || enabled["WAF: IPsum level 3"] || enabled["WAF: NetAPI compromised IPs"] || enabled["WAF: Feodo Tracker"])

	_, err = core.UpdateWAFConfig(core.Ctx, "test", func(c *core.WAFConfig) error { c.Enabled = false; return nil })
	require.NoError(t, err)
	var on int
	require.NoError(t, core.PG.QueryRow(core.Ctx, "SELECT count(*) FROM ip_feeds WHERE name LIKE 'WAF: %' AND enabled").Scan(&on))
	require.Zero(t, on, "switching the WAF off stops its downloads")
}

// With every feed slot taken, a rule that is off must not block WAF changes.
func TestWAFSaveWithoutFreeFeedSlot(t *testing.T) {
	wafTestConfig(t, nil)
	t.Cleanup(func() { _, _ = core.PG.Exec(core.Ctx, "DELETE FROM ip_feeds WHERE name LIKE 'slot %'") })
	_, err := core.PG.Exec(core.Ctx, `INSERT INTO ip_feeds(id,name,source_url,refresh_minutes,created_by,created_at,updated_by,updated_at)
SELECT gen_random_uuid(),'slot '||n,'https://example.com/'||n,60,'test',0,'test',0 FROM generate_series(1,$1::int-(SELECT count(*) FROM ip_feeds)) n`, core.MaxIPFeeds-1)
	require.NoError(t, err)

	enable := func(on bool) error {
		_, err := core.UpdateWAFConfig(core.Ctx, "test", func(c *core.WAFConfig) error {
			for i := range c.Rules {
				if c.Rules[i].ID == "feed-vetter" {
					c.Rules[i].Enabled = on
				}
			}
			return nil
		})
		return err
	}
	require.NoError(t, enable(false))
	_, err = core.AddIPFeed(core.Ctx, "slot last", "https://example.com/last", 60, "test")
	require.NoError(t, err)
	require.ErrorContains(t, enable(true), "need 1 IP feed slots")
	_, err = core.PG.Exec(core.Ctx, "DELETE FROM ip_feeds WHERE name='slot 1'")
	require.NoError(t, err)
	require.NoError(t, enable(true))
	var minutes int
	require.NoError(t, core.PG.QueryRow(core.Ctx, "SELECT refresh_minutes FROM ip_feeds WHERE name='WAF: Vetter attackers' AND enabled").Scan(&minutes))
	require.Equal(t, 60, minutes)
}

func TestWAFPresetFeedsStayWhileBypassRulesUseThem(t *testing.T) {
	wafTestConfig(t, nil)
	var id string
	require.NoError(t, core.PG.QueryRow(core.Ctx, "SELECT id::text FROM ip_feeds WHERE name='WAF: FireHOL level 1'").Scan(&id))
	require.Error(t, core.DeleteIPFeed(core.Ctx, id), "preset feeds are managed by their WAF rule")
	_, err := core.PG.Exec(core.Ctx, "INSERT INTO bypass_rules(rule,meta) VALUES('waf-test-rule','{}')")
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = core.PG.Exec(core.Ctx, "DELETE FROM bypass_rules WHERE rule='waf-test-rule'") })
	_, err = core.PG.Exec(core.Ctx, "INSERT INTO bypass_rule_feeds(rule,feed_id) VALUES('waf-test-rule',$1)", id)
	require.NoError(t, err)
	_, err = core.UpdateWAFConfig(core.Ctx, "test", func(c *core.WAFConfig) error { c.Enabled = false; return nil })
	require.NoError(t, err)
	var on bool
	require.NoError(t, core.PG.QueryRow(core.Ctx, "SELECT enabled FROM ip_feeds WHERE id=$1", id).Scan(&on))
	require.True(t, on, "a feed a bypass rule uses stays enabled")
}

func TestWAFScoreBansAndUnban(t *testing.T) {
	cfg := wafTestConfig(t, map[string]string{"scanner-paths": core.WAFActionDeny})
	cfg.TrustXRealIP = true
	h := &AuthHandler{Cfg: cfg}
	const client = "203.0.113.150"
	t.Cleanup(func() { _ = core.UnbanWAFClient(client) })
	for range 2 {
		code, _ := wafValidate(t, h, client, "/.env")
		require.Equal(t, http.StatusForbidden, code)
	}
	code, _ := wafValidate(t, h, client, "/")
	require.NotEqual(t, http.StatusForbidden, code, "20 points: not banned yet")
	code, _ = wafValidate(t, h, client, "/.git/config")
	require.Equal(t, http.StatusForbidden, code)
	code, _ = wafValidate(t, h, client, "/")
	require.Equal(t, http.StatusForbidden, code, "30 points ban the network for clean requests too")
	require.NotEmpty(t, core.RecentWAFBans())

	require.NoError(t, core.UnbanWAFClient(client))
	code, _ = wafValidate(t, h, client, "/")
	require.NotEqual(t, http.StatusForbidden, code, "unban lifts it at once on this node")
}

func TestWAFVerifiedCrawlerIsNeverScored(t *testing.T) {
	cfg := wafTestConfig(t, map[string]string{"scanner-paths": core.WAFActionDeny})
	cfg.TrustXRealIP = true
	h := &AuthHandler{Cfg: cfg}
	payload := []byte("66.249.64.0/27")
	sum := sha256.Sum256(payload)
	var id string
	require.NoError(t, core.PG.QueryRow(core.Ctx, "UPDATE ip_feeds SET active_version=1,entry_count=1 WHERE name='WAF: Googlebot addresses' RETURNING id").Scan(&id))
	_, err := core.PG.Exec(core.Ctx, "INSERT INTO ip_feed_versions(feed_id,version,checksum,payload,created_at) VALUES($1,1,$2,$3,1)", id, hex.EncodeToString(sum[:]), payload)
	require.NoError(t, err)
	require.NoError(t, core.ReloadIPFeeds(core.Ctx))
	const google, fake, bot = "66.249.64.10", "203.0.113.154", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
	t.Cleanup(func() { _ = core.UnbanWAFClient(google); _ = core.UnbanWAFClient(fake) })

	for range 4 { // 40 points for anyone else: a ban
		code, _ := wafValidateAs(t, h, google, "/.env", bot)
		require.Equal(t, http.StatusForbidden, code, "deny rules still apply")
	}
	code, hdr := wafValidateAs(t, h, google, "/", bot)
	require.NotEqual(t, http.StatusForbidden, code, "never banned")
	require.Empty(t, hdr.Get("X-RAuth-Challenge"), "never challenged for its score")
	require.Zero(t, core.WAFScoreOf(google))
	_, err = core.BanWAFClient(google, "issued before the exemption")
	require.NoError(t, err)
	code, _ = wafValidateAs(t, h, google, "/", bot)
	require.NotEqual(t, http.StatusForbidden, code, "an existing ban does not hold for it")
	code, _ = wafValidate(t, h, google, "/")
	require.Equal(t, http.StatusForbidden, code, "the ban still holds for a browser from that address")

	_, hdr = wafValidateAs(t, h, fake, "/", bot)
	require.Equal(t, "1", hdr.Get("X-RAuth-Challenge"), "a claimed crawler from another address is challenged")
}

func TestWAFNonSolvingClientIsNotBanned(t *testing.T) {
	cfg := wafTestConfig(t, map[string]string{"scanner-paths": core.WAFActionChallenge})
	cfg.TrustXRealIP = true
	h := &AuthHandler{Cfg: cfg}
	const client = "203.0.113.151"
	t.Cleanup(func() { _ = core.UnbanWAFClient(client) })
	for range 12 { // an API client polling a challenged path
		code, _ := wafValidate(t, h, client, "/.env")
		require.Equal(t, http.StatusUnauthorized, code, "challenged, never banned")
	}
}

func TestWAFTrapBansAndTarpitIsBounded(t *testing.T) {
	cfg := wafTestConfig(t, nil)
	cfg.TrustXRealIP = true
	h := &AuthHandler{Cfg: cfg}
	saved := wafTarpitTime
	wafTarpitTime = 10 * time.Millisecond
	t.Cleanup(func() { wafTarpitTime = saved })
	const client = "203.0.113.152"
	t.Cleanup(func() { _ = core.UnbanWAFClient(client) })
	e := echo.New()
	e.IPExtractor = echo.ExtractIPFromRealIPHeader()
	c, rec := createTestContext(e, http.MethodGet, WAFTrapPath+"admin", nil)
	c.Request().Header.Set("X-Real-IP", client)
	c.Request().RemoteAddr = "10.0.0.2:5555"
	require.NoError(t, h.WAFTrap(c))
	require.Equal(t, http.StatusOK, rec.Code)
	banned, err := core.WAFBanned(client)
	require.NoError(t, err)
	require.True(t, banned, "the trap's 30 points reach the ban threshold")

	bucket := core.RateLimitIP("198.51.100.200")
	require.True(t, acquireTarpit(bucket))
	require.True(t, acquireTarpit(bucket))
	require.False(t, acquireTarpit(bucket), "two tarpits per network")
	releaseTarpit(bucket)
	releaseTarpit(bucket)
}

func TestWAFTrapIgnoresExemptClients(t *testing.T) {
	cfg := wafTestConfig(t, nil)
	h := &AuthHandler{Cfg: cfg}
	c, rec := createTestContext(echo.New(), http.MethodGet, WAFTrapPath+"admin", nil)
	c.Request().RemoteAddr = "192.168.1.20:5555"
	require.NoError(t, h.WAFTrap(c))
	require.Equal(t, http.StatusNotFound, rec.Code)
	require.Zero(t, core.WAFScoreOf("192.168.1.20"))

	c, rec = createTestContext(echo.New(), http.MethodGet, WAFTrapPath+"admin", nil)
	c.Request().RemoteAddr = "203.0.113.153:5555"
	c.Request().Header.Set("Sec-Fetch-Site", "cross-site")
	c.Request().Header.Set("Sec-Fetch-Dest", "image")
	require.NoError(t, h.WAFTrap(c))
	require.Equal(t, http.StatusNotFound, rec.Code)
	require.Zero(t, core.WAFScoreOf("203.0.113.153"), "a forged cross-site visit never scores")
}

func TestWAFChallengeGETIsFreeAndFeedInUse(t *testing.T) {
	cfg := wafTestConfig(t, nil)
	cfg.TrustXRealIP = true
	h := &AuthHandler{Cfg: cfg}
	const client = "203.0.113.88"
	e := echo.New()
	e.Renderer = &mockRenderer{}
	for range 70 { // above the 60-attempt bucket: showing the page never counts
		c, rec := createTestContext(e, http.MethodGet, WAFChallengePath, nil)
		c.Request().Header.Set("X-Real-IP", client)
		require.NoError(t, h.WAFChallenge(c))
		require.Equal(t, http.StatusOK, rec.Code)
	}

	// A custom feed named by a WAF rule cannot be deleted or disabled.
	feed, err := core.AddIPFeed(core.Ctx, "audit feed", "https://example.com/list.txt", 60, "test")
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = core.PG.Exec(core.Ctx, "DELETE FROM ip_feeds WHERE id=$1", feed.ID) })
	_, err = core.UpdateWAFConfig(core.Ctx, "test", func(c *core.WAFConfig) error {
		c.Rules = append(c.Rules, core.WAFRule{ID: "custom-feed", Name: "F", Mode: core.WAFModeLog, Action: core.WAFActionDeny, Match: core.WAFMatch{NotInFeeds: []string{feed.ID}}})
		return nil
	})
	require.NoError(t, err)
	require.ErrorIs(t, core.DeleteIPFeed(core.Ctx, feed.ID), core.ErrIPFeedInUse)
	require.ErrorIs(t, core.UpdateIPFeed(core.Ctx, feed.ID, "audit feed", "", 60, false, "test"), core.ErrIPFeedInUse)

	// With the WAF off the challenge page is gone.
	_, err = core.UpdateWAFConfig(core.Ctx, "test", func(c *core.WAFConfig) error { c.Enabled = false; return nil })
	require.NoError(t, err)
	c, rec := createTestContext(e, http.MethodGet, WAFChallengePath, nil)
	require.NoError(t, h.WAFChallenge(c))
	require.Equal(t, http.StatusNotFound, rec.Code)
}
