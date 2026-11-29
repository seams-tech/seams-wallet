-- Refunds of paid orders. A row is stored before the rail call, so a retry finds it.

CREATE TABLE checkout_refunds (
  -- Also the idempotency key of the rail call.
  refund_id TEXT PRIMARY KEY NOT NULL CHECK (length(refund_id) > 0),
  order_id TEXT NOT NULL REFERENCES checkout_orders (order_id),
  attempt_id TEXT NOT NULL REFERENCES checkout_attempts (attempt_id),
  -- The merchant's own name for the refund. A repeat of the request has the same one.
  reference TEXT NOT NULL CHECK (length(reference) > 0),
  amount INTEGER NOT NULL CHECK (amount > 0),
  -- pending: the rail has the refund and the money is not back yet.
  state TEXT NOT NULL CHECK (state IN ('pending', 'succeeded', 'failed')),
  -- 1: the rail answered that it has the refund.
  accepted INTEGER NOT NULL DEFAULT 0 CHECK (accepted IN (0, 1)),
  -- How many times the rail was asked. Only the answer to the one call can say that it failed.
  calls INTEGER NOT NULL DEFAULT 0,
  called_at_ms INTEGER,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL,
  UNIQUE (order_id, reference)
) STRICT;

CREATE INDEX checkout_refunds_order ON checkout_refunds (order_id);
