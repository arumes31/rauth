package core

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestStartGeoUpdater_Logic(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "geotest")
	assert.NoError(t, err)
	defer func() { _ = os.RemoveAll(tempDir) }()

	dbPath := filepath.Join(tempDir, "GeoLite2-Country.mmdb")
	cfg := &Config{
		MaxMindDBPath: dbPath,
	}

	updateCalled := 0
	origUpdateFunc := geoUpdateFunc
	geoUpdateFunc = func(c *Config) error {
		updateCalled++
		// Simulate successful download by creating an empty file
		return os.WriteFile(c.MaxMindDBPath, []byte("fake db"), 0644)
	}
	defer func() { geoUpdateFunc = origUpdateFunc }()

	// Case 1: Database doesn't exist - should call update
	StartGeoUpdater(context.Background(), cfg)
	assert.Equal(t, 1, updateCalled, "Should call update when DB is missing")

	// Case 2: Database exists - should NOT call update again on startup
	updateCalled = 0
	StartGeoUpdater(context.Background(), cfg)
	assert.Equal(t, 0, updateCalled, "Should NOT call update when DB exists")

	// Case 3: City wanted but missing - should call update once more
	cfg.MaxMindEditionIDs = "GeoLite2-Country GeoLite2-City"
	StartGeoUpdater(context.Background(), cfg)
	assert.Equal(t, 1, updateCalled, "Should call update when the wanted City DB is missing")
}

func TestGetCityWithoutUsableInput(t *testing.T) {
	for _, ip := range []string{"", "not-an-ip", "10.0.0.1", "100.64.0.1", "8.8.8.8"} {
		// 8.8.8.8: no City reader is loaded in tests, so it falls back to "".
		assert.Equal(t, "", GetCity(ip), ip)
	}
}

func TestUpdateGeoDB_ConfigGeneration(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "geoconf")
	assert.NoError(t, err)
	defer func() { _ = os.RemoveAll(tempDir) }()

	dbPath := filepath.Join(tempDir, "GeoLite2-Country.mmdb")
	cfg := &Config{
		MaxMindDBPath:     dbPath,
		MaxMindAccountID:  "test-id",
		MaxMindLicenseKey: "test-key",
		MaxMindEditionIDs: "test-edition",
	}

	// Since we can't easily run 'geoipupdate' in many environments,
	// we just test the part before the command execution if we refactor more,
	// or we can just verify the file generation if we split the function.

	// For now, let's just ensure it errors if binary is missing but config is written.
	err = UpdateGeoDB(cfg)
	assert.Error(t, err) // Likely fails because geoipupdate is not in path

	confPath := filepath.Join(tempDir, "GeoIP.conf")
	_, err = os.Stat(confPath)
	assert.NoError(t, err, "GeoIP.conf should have been created")

	content, _ := os.ReadFile(confPath)
	assert.Contains(t, string(content), "AccountID test-id")
	assert.Contains(t, string(content), "LicenseKey test-key")
}

func TestUpdateGeoDB_ConfigErrors(t *testing.T) {
	tests := []struct {
		name string
		cfg  *Config
	}{
		{
			name: "Missing AccountID",
			cfg:  &Config{MaxMindLicenseKey: "key"},
		},
		{
			name: "Missing DB path",
			cfg:  &Config{MaxMindAccountID: "id", MaxMindLicenseKey: "key"},
		},
		{
			name: "Missing LicenseKey",
			cfg:  &Config{MaxMindAccountID: "id"},
		},
	}

	assert.Error(t, UpdateGeoDB(&Config{MaxMindAccountID: "id", MaxMindLicenseKey: "key\nEditionIDs x", MaxMindDBPath: "/tmp/x.mmdb"}))

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := UpdateGeoDB(tt.cfg)
			assert.Error(t, err)
			assert.Contains(t, err.Error(), "not set")
		})
	}
}
