-- The challenges that the wallet server issues for a proof of `auth.prove` with the audience
-- `wallet`. A challenge serves one method, one operation and one owner proof binding, and it is
-- deleted when it is used.
CREATE TABLE IF NOT EXISTS wallet_proof_challenges (
  namespace TEXT NOT NULL,
  org_id TEXT NOT NULL,
  project_id TEXT NOT NULL,
  env_id TEXT NOT NULL,
  challenge TEXT NOT NULL,
  wallet_id TEXT NOT NULL,
  wallet_auth_method_id TEXT NOT NULL,
  operation TEXT NOT NULL,
  owner_proof_binding_digest TEXT NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  PRIMARY KEY (namespace, org_id, project_id, env_id, challenge),
  CHECK (length(challenge) >= 16),
  CHECK (length(wallet_id) > 0),
  CHECK (length(wallet_auth_method_id) > 0),
  CHECK (length(operation) > 0),
  CHECK (length(owner_proof_binding_digest) > 0),
  CHECK (expires_at_ms > 0)
);

CREATE INDEX IF NOT EXISTS wallet_proof_challenges_expiry
  ON wallet_proof_challenges (namespace, org_id, project_id, env_id, expires_at_ms);
