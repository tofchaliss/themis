-- Reverses 000021: the reason column goes; retired_at keeps every retirement.
ALTER TABLE faultline_matches DROP COLUMN IF EXISTS retired_reason;
