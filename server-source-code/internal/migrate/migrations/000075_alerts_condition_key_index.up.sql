-- Lets GET /alerts?condition_key= (the mobile app opening the alert behind a
-- tapped push) find its row without scanning every alert. Not CONCURRENTLY:
-- migrations run inside a transaction.
CREATE INDEX IF NOT EXISTS idx_alerts_condition_key ON alerts ((metadata->>'condition_key'));
