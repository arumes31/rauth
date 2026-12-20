package handlers

import (
	"net/http"
	"sync"
	"time"

	"rauth/internal/core"

	"github.com/labstack/echo/v5"
)

// WAFTrapPath is a link only crawlers that ignore robots.txt and hidden
// markup follow (R10). A visit adds trap points and is answered slowly.
const WAFTrapPath = "/_rauth/t/"

const (
	wafTarpitTotal = 32 // concurrent tarpits on this node
	wafTarpitPerIP = 2  // concurrent tarpits per client network
)

// wafTarpitTime is how long one tarpit drips (a var for tests).
var wafTarpitTime = 20 * time.Second

var wafTarpits = struct {
	sync.Mutex
	total int
	perIP map[string]int
}{perIP: map[string]int{}}

// acquireTarpit reserves a tarpit slot; the caller must release it.
func acquireTarpit(bucket string) bool {
	wafTarpits.Lock()
	defer wafTarpits.Unlock()
	if wafTarpits.total >= wafTarpitTotal || wafTarpits.perIP[bucket] >= wafTarpitPerIP {
		return false
	}
	wafTarpits.total++
	wafTarpits.perIP[bucket]++
	return true
}

func releaseTarpit(bucket string) {
	wafTarpits.Lock()
	defer wafTarpits.Unlock()
	wafTarpits.total--
	if wafTarpits.perIP[bucket]--; wafTarpits.perIP[bucket] <= 0 {
		delete(wafTarpits.perIP, bucket)
	}
}

// WAFTrap scores the visitor and holds the connection with a slow trickle,
// bounded per node and per client, so a tarpit can never exhaust the server.
func (h *AuthHandler) WAFTrap(c *echo.Context) error {
	req := c.Request()
	if !core.WAFActive(req.Context()) {
		return c.NoContent(http.StatusNotFound)
	}
	ip := c.RealIP()
	// A browser fetching the link as an image or from another site (a forged
	// visit on someone else's behalf) is not a crawler: never score it.
	site, dest := req.Header.Get("Sec-Fetch-Site"), req.Header.Get("Sec-Fetch-Dest")
	forged := (site != "" && site != "same-origin" && site != "none") || (dest != "" && dest != "document")
	if forged || !h.Cfg.IsTrustedProxyPeer(req.RemoteAddr) || core.WAFExempt(h.Cfg, ip) || h.Cfg.IsTailscaleBypassSource(ip, req.RemoteAddr) {
		return c.NoContent(http.StatusNotFound)
	}
	host := core.WAFRequestFrom(h.Cfg, req).Host
	if host == "" {
		host = req.Host
	}
	score := core.WAFScoreFor(req.Context(), host)
	if !score.Enabled {
		return c.NoContent(http.StatusNotFound)
	}
	// Already banned: no new strike and no tarpit slot for it.
	if banned, err := core.WAFBanned(ip); err == nil && banned {
		return c.NoContent(http.StatusNotFound)
	}
	core.WAFDecisionsTotal.WithLabelValues("trap", "score").Inc()
	// No trait: every visit counts, not once per window.
	if core.AddWAFScore(ip, core.WAFPointsTrap, "")+0.5 >= float64(score.BanAt) {
		_, _ = core.BanWAFClient(ip, "trap")
	}
	bucket := core.RateLimitIP(ip)
	if !acquireTarpit(bucket) {
		return c.NoContent(http.StatusNotFound)
	}
	defer releaseTarpit(bucket)
	res := c.Response()
	res.Header().Set("Content-Type", "text/html; charset=utf-8")
	res.Header().Set("Cache-Control", "no-store")
	res.Header().Set("X-Robots-Tag", "noindex, nofollow")
	res.Header().Set("X-Accel-Buffering", "no") // let nginx pass the trickle through
	res.WriteHeader(http.StatusOK)
	ctrl := http.NewResponseController(res)
	deadline := time.After(wafTarpitTime)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-c.Request().Context().Done():
			return nil
		case <-deadline:
			return nil
		case <-tick.C:
			// A stalled reader must not pin the slot past the tarpit time.
			_ = ctrl.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, err := res.Write([]byte("<!-- -->\n")); err != nil {
				return nil
			}
			_ = ctrl.Flush()
		}
	}
}

// RobotsTxt keeps well-behaved crawlers out of RAuth's routes, including the trap.
func RobotsTxt(c *echo.Context) error {
	return c.String(http.StatusOK, "User-agent: *\nDisallow: /_rauth/\nDisallow: /rauth\n")
}
