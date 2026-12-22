package core

import (
	"context"
	"log/slog"
	"net/http"
	"strings"

	"github.com/redis/go-redis/v9"
)

// SessionBindingAuthorization enforces the geo-fence and device binding of an
// existing session for the current request, shared by the forward-auth
// endpoint and AuthMiddleware so a stolen cookie is rejected the same way on
// rauth's own pages. On a violation the session is invalidated. It
// distinguishes a binding violation from a failed persistence operation,
// without admitting a request in either case.
func SessionBindingAuthorization(cfg *Config, req *http.Request, token, redisKey string, data map[string]string, clientIP string) (bool, error) {
	valid, err := sessionGeoAuthorization(req.Context(), cfg, token, redisKey, data, clientIP, CountryCodeForContext(req.Context(), clientIP))
	if err != nil || !valid {
		return false, err
	}
	return sessionUAMatches(req, token, redisKey, data, clientIP), nil
}

// invalidateSession removes a session token and both its user and per-IP index
// entries, so HasActiveSessions does not keep seeing a stale ip_sessions entry.
// The session's origin IP entry is removed as well when it differs from the
// current request IP.
func invalidateSession(token, redisKey string, data map[string]string, clientIP string) {
	// Revokes the whole family, including a rotated_to successor.
	if err := RevokeAuthSession(Ctx, token); err != nil {
		slog.Error("Failed to revoke bound session", "error", err)
	}
	if securitySessions != nil {
		return
	}
	// The family script uses the stored IP; also drop stale index entries.
	RemoveSessionIndex(data["username"], token)
	RemoveIPSessionIndex(clientIP, token)
	if data["ip"] != "" && data["ip"] != clientIP {
		RemoveIPSessionIndex(data["ip"], token)
	}
	if TokenDB != nil {
		TokenDB.Del(Ctx, redisKey)
	}
}

// hsetExistingScript sets one field (ARGV[1] = ARGV[2]) only on an existing
// hash, like restampScript, so it never re-creates a deleted session.
var hsetExistingScript = redis.NewScript(`
if redis.call("EXISTS", KEYS[1]) == 1 then
	redis.call("HSET", KEYS[1], ARGV[1], ARGV[2])
	return 1
end
return 0
`)

// sessionGeoAuthorization rejects geo-fence violations and distinguishes failed country persistence.
func sessionGeoAuthorization(ctx context.Context, cfg *Config, token, redisKey string, data map[string]string, clientIP, currentCountry string) (bool, error) {
	if !cfg.IsCountryAllowed(currentCountry) {
		slog.Warn("Access from blocked country", "country", currentCountry, "ip", clientIP)
		LogAudit("BLOCKED_COUNTRY_ACCESS", data["username"], clientIP, map[string]interface{}{"country": currentCountry})
		invalidateSession(token, redisKey, data, clientIP)
		return false, nil
	}

	if data["country"] != "unknown" && currentCountry != "unknown" && data["country"] != currentCountry {
		details := map[string]interface{}{"old": data["country"], "new": currentCountry, "current_ip": clientIP}

		// In lenient mode, tolerate the change (still inside the allowlist) and
		// update the stored country so it is not repeatedly flagged. This avoids
		// spurious logouts for roaming/VPN/CGNAT users.
		if cfg.GeoChangeMode == "lenient" {
			LogAudit("COUNTRY_CHANGE_TOLERATED", data["username"], clientIP, details)
			if securitySessions != nil {
				changed, err := securitySessions.UpdateCountry(ctx, token, currentCountry)
				if err != nil {
					return false, err
				}
				if !changed {
					return false, nil
				}
			} else {
				// Only update a still-existing hash: a plain HSET would re-create
				// a session deleted meanwhile, without a TTL.
				changed, err := hsetExistingScript.Run(ctx, TokenDB, []string{redisKey}, "country", currentCountry).Int()
				if err != nil {
					return false, err
				}
				if changed == 0 {
					return false, nil
				}
			}
			return true, nil
		}

		LogAudit("COUNTRY_CHANGE_DETECTED", data["username"], clientIP, details)
		invalidateSession(token, redisKey, data, clientIP)
		return false, nil
	}

	return true, nil
}

// sessionUAMatches runs the dual-layer device check (User-Agent Client Hints
// with a lenient User-Agent parser fallback). On a mismatch it invalidates the
// session and returns false.
func sessionUAMatches(req *http.Request, token, redisKey string, data map[string]string, clientIP string) bool {
	chPlatform := req.Header.Get("Sec-CH-UA-Platform")
	chMobile := req.Header.Get("Sec-CH-UA-Mobile")
	chModel := req.Header.Get("Sec-CH-UA-Model")

	storedPlatform := data["ua_ch_platform"]
	storedMobile := data["ua_ch_mobile"]
	storedModel := data["ua_ch_model"]

	normalizeCH := func(val string) string { return strings.Trim(val, `"`) }

	uaIsValid := true
	useClientHints := false
	// Compared after normalizing: desktop Chrome sends Sec-CH-UA-Model: "",
	// and two empty models would otherwise count as a successful comparison.
	comparable := func(stored, current string) bool { return normalizeCH(stored) != "" && normalizeCH(current) != "" }

	// If session HAS Hints, we enforce binding if the current request also HAS Hints.
	// If the current request has NO hints but the session DOES, we fall back to UA matching
	// unless we want to be extremely strict (which might break on proxy header stripping).
	//
	// A hint is only compared when it is present on BOTH the stored session and the
	// current request. A hint that is absent on the current request is NOT a mismatch:
	// high-entropy hints (notably Sec-CH-UA-Model) are delivered inconsistently. They are
	// sent to rauth's own origin at login (it advertises Accept-CH/Critical-CH), but the
	// /rauthvalidate auth_request subrequest carries the headers the client sent to the
	// protected app, which usually does not request Client Hints. Treating the missing
	// model hint as a mismatch invalidated every mobile session on the next validation
	// (e.g. stored model "SM-S921B" vs an empty current model), causing a login loop.
	//
	// Client Hints replace the User-Agent check only when at least one hint is
	// present on both sides. Otherwise (e.g. stored platform only, request
	// sends model only) no comparison would run at all, so a request could
	// skip the device check just by choosing which hints it sends.
	if comparable(storedPlatform, chPlatform) || comparable(storedMobile, chMobile) || comparable(storedModel, chModel) {
		useClientHints = true
		if comparable(storedPlatform, chPlatform) && normalizeCH(storedPlatform) != normalizeCH(chPlatform) {
			uaIsValid = false
		}
		if uaIsValid && comparable(storedMobile, chMobile) && normalizeCH(storedMobile) != normalizeCH(chMobile) {
			uaIsValid = false
		}
		if uaIsValid && comparable(storedModel, chModel) && normalizeCH(storedModel) != normalizeCH(chModel) {
			uaIsValid = false
		}
	}

	if !useClientHints {
		// Fallback to lenient User-Agent parser matching.
		uaIsValid = IsUserAgentCompatible(data["user_agent"], req.UserAgent())
	}

	if uaIsValid {
		return true
	}

	details := map[string]interface{}{
		"use_ch":              useClientHints,
		"stored_ua":           data["user_agent"],
		"current_ua":          req.UserAgent(),
		"stored_ch_platform":  storedPlatform,
		"current_ch_platform": chPlatform,
		"stored_ch_model":     storedModel,
		"current_ch_model":    chModel,
	}
	slog.Warn("Session validation failed due to User-Agent/Client-Hint mismatch, invalidating session",
		"username", data["username"], "use_ch", useClientHints,
		"stored_ua", data["user_agent"], "current_ua", req.UserAgent(),
		"stored_ch_platform", storedPlatform, "current_ch_platform", chPlatform,
		"stored_ch_model", storedModel, "current_ch_model", chModel,
	)
	LogAudit("USER_AGENT_MISMATCH_INVALIDATED", data["username"], clientIP, details)
	invalidateSession(token, redisKey, data, clientIP)
	return false
}
