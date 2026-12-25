package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"rauth/internal/clusterconfig"

	"github.com/stretchr/testify/require"
)

// The image's HEALTHCHECK must ask the address the server binds: LISTEN_ADDR
// standalone, public_listen from the node file in cluster mode.
func TestDockerHealthcheckProbesListenAddress(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("needs sh")
	}
	dockerfile, err := os.ReadFile("../../Dockerfile")
	require.NoError(t, err)
	match := regexp.MustCompile(`(?m)^HEALTHCHECK .*?CMD ((?:.*\\\n)*.*)$`).FindSubmatch(dockerfile)
	require.NotNil(t, match, "no shell-form HEALTHCHECK in the Dockerfile")
	probe := strings.ReplaceAll(string(match[1]), "\\\n", "")

	node := clusterconfig.Config{PublicListen: "10.253.42.3:5980", ServiceIP: "100.64.0.3", PrivatePort: 7443}
	compact, err := json.Marshal(node)
	require.NoError(t, err)
	indented, err := json.MarshalIndent(node, "", "  ")
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		listen string
		node   []byte
		want   string
	}{
		"image default":     {":8080", nil, "http://127.0.0.1:8080/health"},
		"empty":             {"", nil, "http://127.0.0.1:80/health"},
		"localhost":         {"localhost:8080", nil, "http://127.0.0.1:8080/health"},
		"IPv6 wildcard":     {"[::]:8080", nil, "http://127.0.0.1:8080/health"},
		"explicit address":  {"127.0.0.2:9090", nil, "http://127.0.0.2:9090/health"},
		"cluster, compact":  {":8080", compact, "http://10.253.42.3:5980/health"},
		"cluster, indented": {":8080", indented, "http://10.253.42.3:5980/health"},
		"cluster, wrapped":  {":8080", bytes.ReplaceAll(indented, []byte(": "), []byte(":\r\n")), "http://10.253.42.3:5980/health"},
	} {
		t.Run(name, func(t *testing.T) {
			file := ""
			if tc.node != nil {
				file = filepath.Join(t.TempDir(), "node.json")
				require.NoError(t, os.WriteFile(file, tc.node, 0o600))
			}
			cmd := exec.CommandContext(t.Context(), sh, "-c", `wget() { for url; do :; done; echo "$url"; }; `+probe)
			cmd.Env = append(os.Environ(), "LISTEN_ADDR="+tc.listen, "CLUSTER_CONFIG_FILE="+filepath.ToSlash(file))
			out, err := cmd.CombinedOutput()
			require.NoError(t, err, string(out))
			require.Equal(t, tc.want, strings.TrimSpace(string(out)))
		})
	}
}
