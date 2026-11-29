-- The wallet of a Seams Auth account has one ID, so a setup that stopped before its proof must not
-- hold that ID forever. A new setup of the account cancels it and restarts the home with its own
-- ceremony. After a proof the signer Workers can hold a key of the ceremony, and each holds one
-- registration of a wallet, so a ceremony with a proof is never replaced.
CREATE TABLE IF NOT EXISTS wallet_registration_proofs (
  namespace TEXT NOT NULL,
  org_id TEXT NOT NULL,
  project_id TEXT NOT NULL,
  env_id TEXT NOT NULL,
  ceremony_id TEXT NOT NULL CHECK (length(ceremony_id) > 0),
  PRIMARY KEY (namespace, org_id, project_id, env_id, ceremony_id)
);

-- A ceremony record first changes when its proof arrives.
CREATE TRIGGER IF NOT EXISTS wallet_registration_proof_recorded
AFTER UPDATE ON registration_ceremony_records
WHEN NEW.record_scope = 'ceremony' AND NEW.version > OLD.version
  AND json_extract(NEW.record_json, '$.intent.walletId') GLOB 'acct_*'
BEGIN
  INSERT INTO wallet_registration_proofs (namespace, org_id, project_id, env_id, ceremony_id)
  VALUES (NEW.namespace, NEW.org_id, NEW.project_id, NEW.env_id,
    json_extract(NEW.record_json, '$.registrationCeremonyId'))
  ON CONFLICT DO NOTHING;
END;

-- The cancelled ceremonies, so that their late writes are refused.
CREATE TABLE IF NOT EXISTS wallet_registration_cancellations (
  namespace TEXT NOT NULL,
  org_id TEXT NOT NULL,
  project_id TEXT NOT NULL,
  env_id TEXT NOT NULL,
  wallet_id TEXT NOT NULL CHECK (wallet_id GLOB 'acct_*'),
  ceremony_id TEXT NOT NULL CHECK (length(ceremony_id) > 0),
  PRIMARY KEY (namespace, org_id, project_id, env_id, ceremony_id)
);

DROP TRIGGER IF EXISTS wallet_execution_identity_immutable;
CREATE TRIGGER IF NOT EXISTS wallet_execution_identity_immutable
BEFORE UPDATE ON wallet_execution_generations
WHEN NEW.namespace IS NOT OLD.namespace OR NEW.org_id IS NOT OLD.org_id
  OR NEW.project_id IS NOT OLD.project_id OR NEW.env_id IS NOT OLD.env_id
  OR NEW.wallet_id IS NOT OLD.wallet_id OR NEW.origin IS NOT OLD.origin
  OR NEW.generation IS NOT OLD.generation
  OR (
    -- The restart of a cancelled registration changes the ceremony and the state.
    NOT (NEW.wallet_id GLOB 'acct_*' AND OLD.origin = 'registration'
      AND OLD.state = 'retired' AND OLD.registration_completion = 'cancelled'
      AND NEW.state = 'registering' AND NEW.registration_completion = 'pending'
      AND NEW.origin_id != OLD.origin_id
      AND NOT EXISTS (
        SELECT 1 FROM wallet_registration_proofs AS proof
        WHERE proof.namespace = OLD.namespace AND proof.org_id = OLD.org_id
          AND proof.project_id = OLD.project_id AND proof.env_id = OLD.env_id
          AND proof.ceremony_id = OLD.origin_id))
    AND (NEW.origin_id IS NOT OLD.origin_id
      OR (NEW.state != OLD.state AND NOT (
        (OLD.state = 'registering' AND NEW.state IN ('active', 'retired')) OR
        (OLD.state = 'inactive' AND NEW.state = 'active') OR
        (OLD.state = 'active' AND NEW.state = 'retired')))))
BEGIN SELECT RAISE(ABORT, 'wallet_execution_identity_conflicts'); END;

DROP TRIGGER IF EXISTS wallet_registration_completion_immutable;
CREATE TRIGGER IF NOT EXISTS wallet_registration_completion_immutable
BEFORE UPDATE ON wallet_execution_generations
WHEN (OLD.registration_completion != 'pending'
      AND NEW.registration_completion != OLD.registration_completion
      AND NEW.origin_id = OLD.origin_id)
  OR (NEW.registration_completion != 'pending' AND NEW.origin != 'registration')
  OR (NEW.registration_completion = 'cancelled' AND NEW.state != 'retired')
  OR (NEW.registration_completion = 'established' AND NEW.state = 'inactive')
BEGIN SELECT RAISE(ABORT, 'wallet_registration_completion_conflicts'); END;

CREATE TRIGGER IF NOT EXISTS wallet_registration_cancellation_recorded
AFTER UPDATE ON wallet_execution_generations
WHEN NEW.origin_id != OLD.origin_id
BEGIN
  INSERT INTO wallet_registration_cancellations
    (namespace, org_id, project_id, env_id, wallet_id, ceremony_id)
  VALUES (OLD.namespace, OLD.org_id, OLD.project_id, OLD.env_id, OLD.wallet_id, OLD.origin_id);
END;

-- A cancelled ceremony is not reserved, written or restarted again.
CREATE TRIGGER IF NOT EXISTS wallet_registration_cancelled_reservation_fence
BEFORE INSERT ON wallet_execution_generations
WHEN NEW.origin = 'registration' AND EXISTS (
  SELECT 1 FROM wallet_registration_cancellations AS cancelled
  WHERE cancelled.namespace = NEW.namespace AND cancelled.org_id = NEW.org_id
    AND cancelled.project_id = NEW.project_id AND cancelled.env_id = NEW.env_id
    AND cancelled.ceremony_id = NEW.origin_id
)
BEGIN SELECT RAISE(ABORT, 'registration_cancelled'); END;

CREATE TRIGGER IF NOT EXISTS wallet_registration_cancelled_restart_fence
BEFORE UPDATE OF origin_id ON wallet_execution_generations
WHEN NEW.origin_id != OLD.origin_id AND EXISTS (
  SELECT 1 FROM wallet_registration_cancellations AS cancelled
  WHERE cancelled.namespace = NEW.namespace AND cancelled.org_id = NEW.org_id
    AND cancelled.project_id = NEW.project_id AND cancelled.env_id = NEW.env_id
    AND cancelled.ceremony_id = NEW.origin_id
)
BEGIN SELECT RAISE(ABORT, 'registration_cancelled'); END;

CREATE TRIGGER IF NOT EXISTS wallet_registration_cancelled_insert_fence
BEFORE INSERT ON registration_ceremony_records
WHEN NEW.record_scope IN ('ceremony', 'setup-ceremony') AND EXISTS (
  SELECT 1 FROM wallet_registration_cancellations AS cancelled
  WHERE cancelled.namespace = NEW.namespace AND cancelled.org_id = NEW.org_id
    AND cancelled.project_id = NEW.project_id AND cancelled.env_id = NEW.env_id
    AND cancelled.ceremony_id = json_extract(NEW.record_json, '$.registrationCeremonyId')
)
BEGIN SELECT RAISE(ABORT, 'registration_cancelled'); END;

CREATE TRIGGER IF NOT EXISTS wallet_registration_cancelled_update_fence
BEFORE UPDATE ON registration_ceremony_records
WHEN OLD.record_scope IN ('ceremony', 'setup-ceremony') AND EXISTS (
  SELECT 1 FROM wallet_registration_cancellations AS cancelled
  WHERE cancelled.namespace = OLD.namespace AND cancelled.org_id = OLD.org_id
    AND cancelled.project_id = OLD.project_id AND cancelled.env_id = OLD.env_id
    AND cancelled.ceremony_id = json_extract(OLD.record_json, '$.registrationCeremonyId')
)
BEGIN SELECT RAISE(ABORT, 'registration_cancelled'); END;
