package handlers

import (
	"net/http"
	"net/url"
	"rauth/internal/core"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/labstack/echo/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Ending one session follows the same account rules as ending all of them.
func TestInvalidateSessionChecksTheAccount(t *testing.T) {
	for mode, unknown := range map[string]string{"redis": "legacy:" + strings.Repeat("0", 64), "sql": uuid.NewString()} {
		t.Run(mode, func(t *testing.T) {
			if mode == "sql" {
				setupSQLRuntimeTest(t)
			} else {
				setupHandlersTest(t)
			}
			for i, user := range []string{"root", "alice"} {
				seedAccount(t, user)
				fields := map[string]interface{}{"username": user, "ip": "203.0.113.5", "status": "valid", "auth_gen": mustGen(t, user)}
				require.NoError(t, core.StoreSession(strings.Repeat(string(rune('a'+i)), 64), user, "203.0.113.5", fields, time.Hour))
			}
			live := func() map[string]string { // account -> session handle
				page, err := core.ListManagedSessions(core.Ctx, "", "", "", 200)
				require.NoError(t, err)
				handles := map[string]string{}
				for _, s := range page.Sessions {
					handles[s["username"]] = s["handle"]
				}
				return handles
			}
			h := &AdminHandler{Cfg: &core.Config{InitialUser: "root"}}
			end := func(admin, user, handle string) int {
				c, rec := createTestContext(echo.New(), http.MethodPost, "/rauthmgmt/session/invalidate", url.Values{"username": {user}, "token": {handle}})
				c.Set("username", admin)
				if err := h.InvalidateSession(c); err != nil {
					var httpErr *echo.HTTPError
					require.ErrorAs(t, err, &httpErr)
					return httpErr.Code
				}
				return rec.Code
			}
			before := live()
			require.Len(t, before, 2)

			assert.Equal(t, http.StatusForbidden, end("boss", "root", before["root"]), "only the root administrator ends its sessions")
			assert.Equal(t, http.StatusNotFound, end("boss", "alice", before["root"]), "the named account must hold the session")
			assert.Equal(t, http.StatusNotFound, end("boss", "alice", unknown))
			assert.Equal(t, http.StatusBadRequest, end("boss", "", before["root"]))
			assert.Equal(t, before, live(), "nothing ended")
			assert.Zero(t, userAuditCount(t, "boss"), "nothing to record")

			assert.Equal(t, http.StatusFound, end("boss", "alice", before["alice"]))
			assert.Equal(t, map[string]string{"root": before["root"]}, live())
			var target string
			require.NoError(t, core.PG.QueryRow(core.Ctx, "SELECT details->>'target' FROM audit_logs WHERE username='boss' AND action='ADMIN_INVALIDATE_SESSION'").Scan(&target))
			assert.Equal(t, "alice", target)
			assert.Equal(t, http.StatusFound, end("root", "root", before["root"]))
			assert.Empty(t, live())
		})
	}
}
