package core

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// countNames returns how many accounts and auth generations have the name in any letter case.
func countNames(t *testing.T, name string) (users, generations int) {
	t.Helper()
	require.NoError(t, PG.QueryRow(Ctx, `SELECT (SELECT count(*) FROM users WHERE lower(username)=lower($1)),
		(SELECT count(*) FROM auth_generations WHERE lower(username)=lower($1))`, name).Scan(&users, &generations))
	return users, generations
}

// Backends may ignore case in X-RAuth-User, so "Admin" must not exist beside "admin".
func TestCreateUserRefusesNameInOtherCase(t *testing.T) {
	newRegressionRedis(t)
	SetBcryptCost(4)
	t.Cleanup(func() { SetBcryptCost(12) })
	require.NoError(t, CreateUser("admin", "Password123", "", true, ""))
	for _, name := range []string{"Admin", "ADMIN", "admin"} {
		require.ErrorIs(t, CreateUser(name, "Password123", "", false, ""), ErrUserExists, name)
	}
	users, generations := countNames(t, "admin")
	assert.Equal(t, 1, users)
	assert.Equal(t, 1, generations, "a refused name leaves nothing behind")
	require.NoError(t, CreateUser("Admin2", "Password123", "", false, ""), "other names stay free")

	require.NoError(t, DeleteUser("admin"))
	require.NoError(t, CreateUser("Admin", "Password123", "", false, ""), "the name is free again")

	// A pair from an older version keeps both accounts.
	require.NoError(t, PutUser(User{Username: "pair"}))
	require.NoError(t, PutUser(User{Username: "Pair"}))
	require.NoError(t, UpdateUser("Pair", map[string]interface{}{"email": "pair@example.com"}))
	users, _ = countNames(t, "pair")
	assert.Equal(t, 2, users)
	require.ErrorIs(t, CreateUser("PAIR", "Password123", "", false, ""), ErrUserExists)
}

func TestRedeemInvitationRefusesNameInOtherCase(t *testing.T) {
	for mode, setup := range map[string]func(*testing.T){"redis": func(t *testing.T) { newRegressionRedis(t) }, "sql": sqlSecurityFixture} {
		t.Run(mode, func(t *testing.T) {
			setup(t)
			SetBcryptCost(4)
			t.Cleanup(func() { SetBcryptCost(12) })
			require.NoError(t, CreateUser("admin", "Password123", "", true, ""))
			id := strings.Repeat("e", 64)
			require.NoError(t, StoreAuthArtifact(Invitation, id, []byte("guest@example.com"), "", "", time.Hour))

			require.ErrorIs(t, RedeemInvitation(id, "Admin", "Password123"), ErrUserExists)
			users, generations := countNames(t, "admin")
			assert.Equal(t, 1, users)
			assert.Equal(t, 1, generations, "a refused name leaves nothing behind")

			require.NoError(t, RedeemInvitation(id, "guest", "Password123"), "a refused invitation stays usable")
			_, err := GetAuthArtifact(Invitation, id)
			require.ErrorIs(t, err, ErrAuthArtifactMissing)
		})
	}
}

// Parallel claims of names that differ only in case: exactly one gets an account.
func TestParallelNameClaimsIgnoreCase(t *testing.T) {
	sqlSecurityFixture(t)
	SetBcryptCost(4)
	t.Cleanup(func() { SetBcryptCost(12) })
	names := []string{"racer", "Racer", "RACER", "rAcer", "raCer", "racEr", "raceR", "RAcer"}
	errs := make([]error, len(names))
	gate := make(chan struct{})
	var wg sync.WaitGroup
	for i, name := range names {
		id := strings.Repeat(string(rune('a'+i)), 64)
		require.NoError(t, StoreAuthArtifact(Invitation, id, []byte("guest@example.com"), "", "", time.Hour))
		wg.Go(func() {
			<-gate
			if i%2 == 0 {
				errs[i] = CreateUser(name, "Password123", "", false, "")
			} else {
				errs[i] = RedeemInvitation(id, name, "Password123")
			}
		})
	}
	close(gate)
	wg.Wait()
	won := 0
	for i, err := range errs {
		if err == nil {
			won++
		} else {
			assert.ErrorIs(t, err, ErrUserExists, names[i])
		}
	}
	assert.Equal(t, 1, won)
	users, generations := countNames(t, "racer")
	assert.Equal(t, 1, users)
	assert.Equal(t, 1, generations)
}
