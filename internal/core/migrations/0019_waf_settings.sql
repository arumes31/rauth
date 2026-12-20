-- Cluster-wide WAF policy (rule templates, custom rules, host settings).
-- A single row; no row means the built-in defaults (DefaultWAFConfig: enabled, built-in rules).
CREATE TABLE waf_settings (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 config jsonb NOT NULL,
 updated_by text NOT NULL DEFAULT '',
 updated_at bigint NOT NULL DEFAULT 0
);
