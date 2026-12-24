package handlers

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"rauth/internal/core"
	"runtime"
	"sync"
	"time"

	"github.com/labstack/echo/v5"
	"github.com/redis/go-redis/v9"
)

type HealthHandler struct {
	Cfg *core.Config
}

type HealthStatus struct {
	Status    string                 `json:"status"`
	Timestamp string                 `json:"timestamp"`
	Checks    map[string]string      `json:"checks"`
	GeoIP     map[string]interface{} `json:"geoip"`
	System    map[string]interface{} `json:"system,omitempty"`
}

func redisPing(parent context.Context, client *redis.Client) func() error {
	return func() error {
		if client == nil {
			return errors.New("redis authority is not initialized")
		}
		ctx, cancel := context.WithTimeout(parent, 3*time.Second)
		defer cancel()
		return client.Ping(ctx).Err()
	}
}

var memAlloc struct {
	sync.Mutex
	at    time.Time
	alloc uint64
}

// cachedMemAlloc throttles runtime.ReadMemStats, which stops the world, to
// once per few seconds however often /health is polled.
func cachedMemAlloc() uint64 {
	memAlloc.Lock()
	defer memAlloc.Unlock()
	if time.Since(memAlloc.at) > 5*time.Second {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		memAlloc.at, memAlloc.alloc = time.Now(), m.Alloc
	}
	return memAlloc.alloc
}

func (h *HealthHandler) Check(c *echo.Context) error {
	// /health is public. File paths and runtime details are only returned to
	// clients inside METRICS_ALLOWED_IPS; everyone gets the status and
	// per-check verdicts. Raw errors are logged, never returned.
	detailed := h.Cfg.IsClientAllowed(c.RealIP(), c.Request().RemoteAddr, h.Cfg.MetricsAllowedIPs)
	status := "OK"
	checks := make(map[string]string, 4)

	// Back-end checks. These are required for the service to function, so a
	// failure makes the service unready (503), not merely degraded.
	checkFuncs := []struct {
		name string
		ping func() error
	}{
		{"postgres", func() error {
			if core.PG == nil {
				return errors.New("postgres not initialized")
			}
			ctx, cancel := context.WithTimeout(c.Request().Context(), 3*time.Second)
			defer cancel()
			return core.PG.Ping(ctx)
		}},
	}
	if core.SQLAuthenticationEnabled() {
		checkFuncs = append(checkFuncs, struct {
			name string
			ping func() error
		}{"auth_state", func() error { return core.CheckAuthenticationAuthority(c.Request().Context()) }})
	} else {
		checkFuncs = append(checkFuncs, struct {
			name string
			ping func() error
		}{"redis_token", redisPing(c.Request().Context(), core.TokenDB)}, struct {
			name string
			ping func() error
		}{"redis_rate", redisPing(c.Request().Context(), core.RateLimitDB)}, struct {
			name string
			ping func() error
		}{"redis_invite", redisPing(c.Request().Context(), core.InviteDB)})
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, check := range checkFuncs {
		name := check.name
		ping := check.ping
		wg.Add(1)
		go func(name string, ping func() error) {
			defer wg.Done()
			err := ping()

			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				// The raw error can contain dial addresses; keep it in the logs.
				slog.Error("Health check failed", "check", name, "error", err)
				checks[name] = "FAIL"
				status = "FAIL"
			} else {
				checks[name] = "OK"
			}
		}(name, ping)
	}
	wg.Wait()

	// GeoIP Metadata
	geoMetadata := core.GetGeoMetadata()
	if loaded, _ := geoMetadata["loaded"].(bool); loaded {
		checks["geoip_database"] = "OK"
	} else {
		checks["geoip_database"] = "WARN: Not Loaded"
		if status == "OK" {
			status = "DEGRADED"
		}
	}

	if core.IPFeedPolicyReady() {
		checks["ip_feed_policy"] = "OK"
	} else {
		checks["ip_feed_policy"] = "WARN: Default snapshot not loaded"
		if status == "OK" {
			status = "DEGRADED"
		}
	}

	// System Info (trusted clients only)
	var systemInfo map[string]interface{}
	if detailed {
		systemInfo = map[string]interface{}{
			"goroutines":     runtime.NumGoroutine(),
			"memory_alloc":   cachedMemAlloc() / 1024 / 1024, // MB
			"go_version":     runtime.Version(),
			"uptime_seconds": int(time.Since(core.StartTime).Seconds()),
		}
	} else {
		geoMetadata = map[string]interface{}{"loaded": geoMetadata["loaded"]}
	}

	response := HealthStatus{
		Status:    status,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Checks:    checks,
		GeoIP:     geoMetadata,
		System:    systemInfo,
	}

	httpStatus := http.StatusOK
	if status == "FAIL" {
		httpStatus = http.StatusServiceUnavailable
	}

	return c.JSON(httpStatus, response)
}
