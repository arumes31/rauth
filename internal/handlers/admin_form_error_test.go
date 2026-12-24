package handlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"rauth/internal/core"
	"testing"

	"github.com/labstack/echo/v5"
)

func TestAdminFormError(t *testing.T) {
	for _, tt := range []struct {
		err    error
		status int
		shown  bool
	}{
		{core.ErrIPFeedNotFound, http.StatusNotFound, true},
		{fmt.Errorf("wrap: %w", core.ErrUserExists), http.StatusConflict, true},
		{core.ErrIPFeedBusy, http.StatusConflict, true},
		{core.ErrPolicySchemaV2, http.StatusBadRequest, true},
		{errors.New(`relation "ip_feeds" does not exist`), http.StatusInternalServerError, false},
		{context.DeadlineExceeded, http.StatusServiceUnavailable, false},
	} {
		var he *echo.HTTPError
		if !errors.As(adminFormError(tt.err), &he) || he.Code != tt.status {
			t.Fatalf("%v: got %v, want %d", tt.err, he, tt.status)
		}
		if shown := he.Message == tt.err.Error(); shown != tt.shown {
			t.Fatalf("%v: message %q shown=%v", tt.err, he.Message, shown)
		}
	}
}
