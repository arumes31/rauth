-- Tamper evidence for the audit log: every entry stores the hash of the
-- previous chained entry and its own hash over its content plus that link.
-- Entries written before this migration stay NULL (unchained).
ALTER TABLE audit_logs ADD COLUMN prev_hash bytea, ADD COLUMN hash bytea;
CREATE INDEX audit_logs_chain_idx ON audit_logs (id DESC) WHERE hash IS NOT NULL;
