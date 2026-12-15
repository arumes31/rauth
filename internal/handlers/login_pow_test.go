package handlers

import (
	"crypto/sha256"
	"math/bits"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	"rauth/internal/core"

	"github.com/labstack/echo/v5"
	"github.com/stretchr/testify/require"
)

func TestLoginRequiresProofOfWork(t *testing.T) {
	cfg := setupSQLRuntimeTest(t)
	cfg.LoginPowDifficulty = 4
	core.SetBcryptCost(4)
	t.Cleanup(func() { core.SetBcryptCost(12) })
	const user = "pow-user"
	require.NoError(t, core.CreateUser(user, "Password123!", "", true, "JBSWY3DPEHPK3PXP"))
	e := echo.New()
	e.Renderer = &mockRenderer{}
	h := &AuthHandler{Cfg: cfg}

	post := func(extra url.Values) int {
		form := url.Values{"username": {user}, "password": {"Password123!"}}
		for k, v := range extra {
			form[k] = v
		}
		c, rec := createTestContext(e, http.MethodPost, "/rauthlogin", form)
		require.NoError(t, h.Login(c))
		return rec.Code
	}

	require.Equal(t, http.StatusBadRequest, post(nil), "missing proof must be refused")

	solve := func(challenge string, need int) string {
		for i := 0; ; i++ {
			sum := sha256.Sum256([]byte(challenge + ":" + strconv.Itoa(i)))
			if bits.LeadingZeros8(sum[0]) >= need {
				return strconv.Itoa(i)
			}
		}
	}
	easy := core.NewPowChallenge(cfg.ServerSecret, 3, time.Now())
	easySol := easy
	for i := 0; ; i++ { // a counter that meets 3 bits but not 4
		sum := sha256.Sum256([]byte(easy + ":" + strconv.Itoa(i)))
		if z := bits.LeadingZeros8(sum[0]); z == 3 {
			easySol = strconv.Itoa(i)
			break
		}
	}
	require.Equal(t, http.StatusBadRequest, post(url.Values{"pow_challenge": {easy}, "pow_solution": {easySol}}), "an easier stockpiled challenge must be refused")

	challenge := core.NewPowChallenge(cfg.ServerSecret, 4, time.Now())
	solution := solve(challenge, 4)
	proof := url.Values{"pow_challenge": {challenge}, "pow_solution": {solution}}
	require.Equal(t, http.StatusOK, post(proof), "solved proof must pass")
	require.Equal(t, http.StatusBadRequest, post(proof), "a proof is single use")
}
