package handlers

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/labstack/echo/v5"

	"rauth/internal/core"
)

func TestParseAuditFilter(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	tests := []struct {
		query string
		want  core.AuditFilter
	}{
		{"", core.AuditFilter{}},
		{"audit_actor=+bob+&audit_action=ADMIN_BYPASS_&audit_range=1h", core.AuditFilter{Actor: "bob", ActionPrefix: "ADMIN_BYPASS_", Since: 1_000_000 - 3600}},
		{"audit_action=admin%25&audit_range=99y", core.AuditFilter{}},
	}
	e := echo.New()
	for _, tt := range tests {
		c := e.NewContext(httptest.NewRequest("GET", "/rauthmgmt?"+tt.query, nil), httptest.NewRecorder())
		got, q := parseAuditFilter(c, now)
		if got != tt.want {
			t.Errorf("%q: got %+v, want %+v", tt.query, got, tt.want)
		}
		if q.Active() != (tt.want != core.AuditFilter{}) {
			t.Errorf("%q: Active() = %v", tt.query, q.Active())
		}
	}
	_, q := parseAuditFilter(e.NewContext(httptest.NewRequest("GET", "/rauthmgmt?audit_actor=a%26b", nil), httptest.NewRecorder()), now)
	if h := q.ActionChips[2].Href; h != "/rauthmgmt?audit_action=ADMIN_BYPASS_&audit_actor=a%26b#audit" {
		t.Errorf("chip href %q", h)
	}
}
