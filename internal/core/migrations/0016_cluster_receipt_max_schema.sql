-- Newest worker policy document schema each node reported it can enforce.
-- Receipts from nodes that predate the field count as schema 1.
ALTER TABLE cluster_policy_receipts ADD COLUMN max_schema smallint NOT NULL DEFAULT 1 CHECK(max_schema BETWEEN 1 AND 255);
