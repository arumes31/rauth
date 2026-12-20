package core

// UserActivity is the directory's per-user sign-in summary.
type UserActivity struct {
	LastSeen int64 // unix seconds of the newest successful sign-in, 0 = never
	Passkeys int
}

// ListUserActivity returns the last successful sign-in (password or passkey)
// and the passkey count of every user, in one query. Each last-seen lookup
// walks the per-user audit index newest first; entries older than the account
// belong to an earlier account with the same name and are ignored.
func ListUserActivity() (map[string]UserActivity, error) {
	ctx, cancel := dbCtx()
	defer cancel()
	rows, err := PG.Query(ctx, `SELECT u.username,
		COALESCE((SELECT a.ts FROM audit_logs a
			WHERE a.username = u.username AND a.username <> '' AND a.ts >= u.created_at
			AND a.action IN ('LOGIN_SUCCESS', 'LOGIN_SUCCESS_PASSKEY')
			ORDER BY a.id DESC LIMIT 1), 0),
		(SELECT count(*) FROM webauthn_credentials w WHERE w.username = u.username)
		FROM users u`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]UserActivity{}
	for rows.Next() {
		var name string
		var a UserActivity
		if err := rows.Scan(&name, &a.LastSeen, &a.Passkeys); err != nil {
			return nil, err
		}
		out[name] = a
	}
	return out, rows.Err()
}
