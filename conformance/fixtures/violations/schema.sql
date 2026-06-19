-- VIOLATION fixture: a durable table of event content breaks Inv 4 (boundary, not a
-- store). Triggers no-durable-content-store (WARN).
CREATE TABLE events (
  id            TEXT PRIMARY KEY,
  source        TEXT NOT NULL,
  raw_body      TEXT NOT NULL,
  summary       TEXT NOT NULL,
  received_at   TIMESTAMP NOT NULL
);
