-- Returning customers. A customer is the subject of a login token of the project's identity.

ALTER TABLE checkout_orders ADD COLUMN customer_subject TEXT;

CREATE INDEX checkout_orders_customer ON checkout_orders (project_id, customer_subject, created_at_ms)
WHERE customer_subject IS NOT NULL;

-- The provider's customer for a subject, so that saved methods stay with their provider.
CREATE TABLE checkout_customers (
  project_id TEXT NOT NULL REFERENCES checkout_projects (project_id),
  subject TEXT NOT NULL CHECK (length(subject) > 0),
  rail_id TEXT NOT NULL,
  rail_customer_ref TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL,
  PRIMARY KEY (project_id, subject, rail_id)
) STRICT;

-- The challenges of one-tap payments. Each one is for one order and one customer, and it is
-- used once.
CREATE TABLE checkout_challenges (
  challenge TEXT PRIMARY KEY NOT NULL CHECK (length(challenge) > 0),
  order_id TEXT NOT NULL REFERENCES checkout_orders (order_id),
  subject TEXT NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  used_at_ms INTEGER
) STRICT;
