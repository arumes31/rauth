-- Worker receipts may report a worker-profiles.json fingerprint mismatch.
ALTER TABLE cluster_policy_receipts ADD COLUMN profile_mismatch boolean NOT NULL DEFAULT false;
-- Observed HA changes (primary, timeline, quorum). The reason is not observed.
CREATE TABLE cluster_ha_events (
 id bigserial PRIMARY KEY,
 cluster_id uuid NOT NULL,
 observed_at timestamptz NOT NULL,
 kind text NOT NULL CHECK(kind IN ('primary','timeline','quorum')),
 from_value text NOT NULL CHECK(length(from_value)<=64),
 to_value text NOT NULL CHECK(length(to_value)<=64));
CREATE INDEX cluster_ha_events_recent ON cluster_ha_events(cluster_id,id DESC);
