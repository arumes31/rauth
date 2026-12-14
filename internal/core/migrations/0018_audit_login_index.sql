-- Last-seen lookup in the user directory: newest sign-in per user without
-- walking the user's whole audit history.
CREATE INDEX IF NOT EXISTS audit_logs_login_success_idx ON audit_logs (username, id DESC)
    WHERE action IN ('LOGIN_SUCCESS', 'LOGIN_SUCCESS_PASSKEY');
