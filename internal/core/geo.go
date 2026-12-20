package core

import (
	"container/list"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/geoip2-golang"
	"github.com/oschwald/maxminddb-golang"
)

type lruEntry struct {
	key   string
	value string
}

type geoCountryReader interface {
	Country(net.IP) (*geoip2.Country, error)
	Metadata() maxminddb.Metadata
	Close() error
}

type GeoLRUCache struct {
	capacity int
	cache    map[string]*list.Element
	list     *list.List
	lock     sync.Mutex
}

func NewGeoLRUCache(capacity int) *GeoLRUCache {
	return &GeoLRUCache{
		capacity: capacity,
		cache:    make(map[string]*list.Element),
		list:     list.New(),
	}
}

func (c *GeoLRUCache) Get(key string) (string, bool) {
	c.lock.Lock()
	defer c.lock.Unlock()
	if elem, ok := c.cache[key]; ok {
		c.list.MoveToFront(elem)
		return elem.Value.(*lruEntry).value, true
	}
	return "", false
}

func (c *GeoLRUCache) Put(key, value string) {
	c.lock.Lock()
	defer c.lock.Unlock()
	if elem, ok := c.cache[key]; ok {
		c.list.MoveToFront(elem)
		elem.Value.(*lruEntry).value = value
		return
	}
	if c.capacity <= 0 {
		return
	}
	if c.list.Len() >= c.capacity {
		oldest := c.list.Back()
		if oldest != nil {
			c.list.Remove(oldest)
			delete(c.cache, oldest.Value.(*lruEntry).key)
		}
	}
	entry := &lruEntry{key, value}
	elem := c.list.PushFront(entry)
	c.cache[key] = elem
}

// Purge drops every entry, e.g. after the database behind them changed.
func (c *GeoLRUCache) Purge() {
	c.lock.Lock()
	defer c.lock.Unlock()
	c.cache = make(map[string]*list.Element)
	c.list.Init()
}

// geoCacheKey is the canonical form of ip, so ::ffff:1.2.3.4 and 1.2.3.4 share an entry.
func geoCacheKey(ip net.IP) string {
	addr, _ := netip.AddrFromSlice(ip)
	return addr.Unmap().String()
}

// geoCacheCapacity is the maximum number of IP->country entries cached in memory.
const geoCacheCapacity = 1000

var (
	GeoCache      = NewGeoLRUCache(geoCacheCapacity)
	geoReader     geoCountryReader
	geoReaderPath string
	geoLock       sync.RWMutex
	once          sync.Once

	// For testing
	geoUpdateFunc = UpdateGeoDB

	// Optional GeoLite2-City database beside the country database, used only to
	// show a city next to sessions. Guarded by geoLock like geoReader.
	cityReader *geoip2.Reader
	CityCache  = NewGeoLRUCache(geoCacheCapacity)
)

// cityDBPath is the GeoLite2-City file geoipupdate writes beside the country DB.
func cityDBPath(countryPath string) string {
	return filepath.Join(filepath.Dir(countryPath), "GeoLite2-City.mmdb")
}

// InitGeoReader initializes the MaxMind database reader
func InitGeoReader() {
	once.Do(func() {
		cfg := LoadConfig()
		reloadReader(cfg.MaxMindDBPath)
	})
}

func reloadReader(path string) {
	// Open the new database before taking the lock, so lookups keep using the
	// old one meanwhile and a failed open leaves it in place.
	reader, err := geoip2.Open(path)
	if err != nil {
		slog.Warn("Failed to open MaxMind database", "path", path, "error", err)
		return
	}

	// The write lock waits for every in-flight lookup (they hold the read lock
	// for the whole lookup), so closing the old reader here is safe.
	geoLock.Lock()
	old := geoReader
	geoReader = reader
	geoReaderPath = path
	GeoCache.Purge()
	if old != nil {
		if err := old.Close(); err != nil {
			slog.Warn("Failed to close MaxMind database", "error", err)
		}
	}
	geoLock.Unlock()

	// Update metadata metric
	metadata := reader.Metadata()
	GeoIPDBBuildTimestamp.Set(float64(metadata.BuildEpoch))

	slog.Info("MaxMind database loaded", "path", path, "build_epoch", metadata.BuildEpoch)
	reloadCityReader(cityDBPath(path))
}

// reloadCityReader opens the optional City database; when it is missing the
// session views fall back to the country.
func reloadCityReader(path string) {
	if _, err := os.Stat(path); err != nil {
		slog.Debug("GeoLite2-City database not available", "path", path)
		return
	}
	reader, err := geoip2.Open(path)
	if err != nil {
		slog.Warn("Failed to open MaxMind City database", "path", path, "error", err)
		return
	}
	geoLock.Lock()
	old := cityReader
	cityReader = reader
	CityCache.Purge()
	if old != nil {
		if err := old.Close(); err != nil {
			slog.Warn("Failed to close MaxMind City database", "error", err)
		}
	}
	geoLock.Unlock()
}

// GetCity returns the English city name of a public IP, or "" when the City
// database is missing or has no city for it.
func GetCity(ipStr string) string {
	parsedIP := net.ParseIP(ipStr)
	if parsedIP == nil || privateNetworkLabel(parsedIP) != "" {
		return ""
	}
	ipStr = geoCacheKey(parsedIP)
	if city, ok := CityCache.Get(ipStr); ok {
		return city
	}
	// Hold the read lock for the whole lookup, see GetCountryCode.
	geoLock.RLock()
	reader := cityReader
	if reader == nil {
		geoLock.RUnlock()
		return ""
	}
	record, err := reader.City(parsedIP)
	geoLock.RUnlock()
	if err != nil {
		return ""
	}
	city := record.City.Names["en"]
	CityCache.Put(ipStr, city)
	return city
}

// StartGeoUpdater downloads missing databases, loads them and refreshes them
// every 72h until ctx is cancelled.
func StartGeoUpdater(ctx context.Context, cfg *Config) {
	if cfg.MaxMindDBPath == "" {
		slog.Warn("MAXMIND_DB_PATH is empty, GeoIP updater disabled")
		return
	}
	dbDir := filepath.Dir(cfg.MaxMindDBPath)

	// Ensure directory exists and has correct permissions
	if err := os.MkdirAll(dbDir, 0700); err != nil {
		slog.Error("Failed to create GeoIP directory", "path", dbDir, "error", err)
		return
	}
	// #nosec G302
	if err := os.Chmod(dbDir, 0700); err != nil {
		slog.Warn("Failed to enforce GeoIP directory permissions", "path", dbDir, "error", err)
	}

	// 1. Download on startup only if a wanted database is missing
	_, countryErr := os.Stat(cfg.MaxMindDBPath)
	_, cityErr := os.Stat(cityDBPath(cfg.MaxMindDBPath))
	cityMissing := os.IsNotExist(cityErr) && strings.Contains(cfg.MaxMindEditionIDs, "GeoLite2-City")
	if os.IsNotExist(countryErr) || cityMissing {
		slog.Info("GeoIP database missing, performing initial download")
		if err := geoUpdateFunc(cfg); err != nil {
			slog.Error("Initial GeoIP download failed", "error", err)
		}
	} else {
		slog.Info("GeoIP database exists, skipping initial download")
	}
	// A failed download still leaves an existing country database usable.
	if _, err := os.Stat(cfg.MaxMindDBPath); err == nil {
		reloadReader(cfg.MaxMindDBPath)
	}

	// 2. Update only every 72h
	go func() {
		ticker := time.NewTicker(72 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			slog.Info("Running scheduled GeoIP update")
			if err := geoUpdateFunc(cfg); err != nil {
				slog.Error("Scheduled GeoIP update failed", "error", err)
				// If download fails, don't replace - geoipupdate handles this by downloading to .new
				continue
			}
			reloadReader(cfg.MaxMindDBPath)
		}
	}()
}

func UpdateGeoDB(cfg *Config) error {
	if cfg.MaxMindAccountID == "" || cfg.MaxMindLicenseKey == "" {
		return fmt.Errorf("MAXMIND_ACCOUNT_ID or MAXMIND_LICENSE_KEY not set")
	}
	if cfg.MaxMindDBPath == "" {
		return fmt.Errorf("MAXMIND_DB_PATH not set")
	}
	// A newline would inject extra directives into GeoIP.conf.
	for _, v := range []string{cfg.MaxMindAccountID, cfg.MaxMindLicenseKey, cfg.MaxMindEditionIDs, cfg.MaxMindDBPath} {
		if strings.ContainsAny(v, "\r\n") {
			return fmt.Errorf("MaxMind settings must not contain line breaks")
		}
	}

	dbDir := filepath.Dir(cfg.MaxMindDBPath)
	confPath := filepath.Join(dbDir, "GeoIP.conf")

	content := fmt.Sprintf("AccountID %s\nLicenseKey %s\nEditionIDs %s\nDatabaseDirectory %s\n",
		cfg.MaxMindAccountID, cfg.MaxMindLicenseKey, cfg.MaxMindEditionIDs, dbDir)

	if err := os.WriteFile(confPath, []byte(content), 0600); err != nil {
		return fmt.Errorf("failed to write GeoIP.conf: %w", err)
	}

	// #nosec G204 - These paths are derived from trusted internal configuration
	cmd := exec.Command("geoipupdate", "-v", "-f", confPath, "-d", dbDir)
	// Verbose output can echo account details, so it is never logged.
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("geoipupdate failed: %w", err)
	}

	slog.Info("GeoIP database updated successfully")
	return nil
}

func GetCountryCode(ipStr string) string {
	parsedIP := net.ParseIP(ipStr)
	if parsedIP == nil {
		GeoIPLookupsTotal.WithLabelValues("invalid").Inc()
		return "unknown"
	}

	if label := privateNetworkLabel(parsedIP); label != "" {
		GeoIPLookupsTotal.WithLabelValues(strings.ToLower(label)).Inc()
		return label
	}

	// Memory Cache Check
	ipStr = geoCacheKey(parsedIP)
	if code, ok := GeoCache.Get(ipStr); ok {
		GeoIPLookupsTotal.WithLabelValues("hit").Inc()
		return code
	}

	// Native lookup. Hold the read lock for the whole lookup: reloadReader closes
	// (unmaps) the old reader under the write lock, so a lookup running outside
	// the lock could read freed memory and crash the process.
	geoLock.RLock()
	reader := geoReader
	if reader == nil {
		geoLock.RUnlock()
		GeoIPLookupsTotal.WithLabelValues("unloaded").Inc()
		return "unknown"
	}
	record, err := reader.Country(parsedIP)
	geoLock.RUnlock()
	if err != nil {
		GeoIPLookupsTotal.WithLabelValues("error").Inc()
		return "unknown"
	}

	countryCode := record.Country.IsoCode
	if countryCode == "" {
		countryCode = "unknown"
		GeoIPLookupsTotal.WithLabelValues("miss").Inc()
	} else {
		GeoIPLookupsTotal.WithLabelValues("lookup").Inc()
	}

	// Cache result
	GeoCache.Put(ipStr, countryCode)

	return countryCode
}

func GetGeoMetadata() map[string]interface{} {
	geoLock.RLock()
	defer geoLock.RUnlock()

	loaded := geoReader != nil
	var buildDate uint64
	var path string
	if loaded {
		m := geoReader.Metadata()
		buildDate = uint64(m.BuildEpoch)
		path = geoReaderPath
	}

	return map[string]interface{}{
		"loaded":     loaded,
		"build_date": buildDate,
		"path":       path,
	}
}

func IsPrivateIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	return isPrivateNetIP(ip)
}

var (
	tailscaleNetV4 = &net.IPNet{IP: net.IPv4(100, 64, 0, 0).To4(), Mask: net.CIDRMask(10, 32)}
	tailscaleNetV6 = &net.IPNet{IP: net.ParseIP("fd7a:115c:a1e0::"), Mask: net.CIDRMask(48, 128)}
)

// privateNetworkLabel returns "Tailscale", "Internal" or "" for a public IP.
// It is the single definition of a private network for labels and policy.
// Tailscale is checked first because its IPv6 range is inside the ULA range.
func privateNetworkLabel(ip net.IP) string {
	if tailscaleNetV4.Contains(ip) || tailscaleNetV6.Contains(ip) {
		return "Tailscale"
	}
	if isPrivateNetIP(ip) {
		return "Internal"
	}
	return ""
}

func isPrivateNetIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsPrivate()
}
