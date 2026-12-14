-- Browsers a user chose to trust after a full password + second-factor
-- sign-in ("Remember this device"). Only a SHA-256 of the cookie token is
-- stored. A row is valid only while auth_gen matches the user's current
-- generation, so any password or 2FA reset revokes every trusted device.
CREATE TABLE trusted_devices (
 token_hash bytea PRIMARY KEY CHECK(octet_length(token_hash)=32),
 id uuid NOT NULL UNIQUE,
 username text NOT NULL REFERENCES users(username) ON DELETE CASCADE,
 auth_gen bigint NOT NULL CHECK(auth_gen>=0),
 label text NOT NULL DEFAULT '' CHECK(length(label)<=200),
 created_ip text NOT NULL DEFAULT '',
 created_at timestamptz NOT NULL DEFAULT now(),
 last_used_at timestamptz,
 expires_at timestamptz NOT NULL
);
CREATE INDEX trusted_devices_user_idx ON trusted_devices(username);
CREATE INDEX trusted_devices_expiry_idx ON trusted_devices(expires_at);
