-- SSO transactions carry a session's fields into the app-origin session, so
-- they must hold as much as auth_sessions.payload (0004).
ALTER TABLE auth_sso_transactions DROP CONSTRAINT auth_sso_transactions_payload_check;
ALTER TABLE auth_sso_transactions ADD CONSTRAINT auth_sso_transactions_payload_check CHECK (octet_length(payload) <= 32768);
