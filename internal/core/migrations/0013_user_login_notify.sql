-- Per-user opt-out of the sign-in notification email (default: notify).
ALTER TABLE users ADD COLUMN login_notify boolean NOT NULL DEFAULT true;
