import { WalletSessionStatusReadScope } from '../relayer/walletSessionAuthorizationStatus';
import type { WebAuthnAuthenticationCredential } from '../../types/webauthn';
import type { RouterAbEcdsaPostRegistrationSessionActivationPolicyV1 } from '@protocol/router-ab/routerAbEcdsaDerivation';
import type {
  PasskeyWalletUnlockEd25519Session,
  PasskeyWalletUnlockInputWithoutEcdsaActivation,
  PasskeyWalletUnlockInputWithEcdsaActivation,
} from './rpcCalls';
import { verifyPasskeyWalletUnlock } from './rpcCalls';

declare const credential: WebAuthnAuthenticationCredential;
declare const activationPolicy: RouterAbEcdsaPostRegistrationSessionActivationPolicyV1;
declare const ed25519Session: PasskeyWalletUnlockEd25519Session;

if (ed25519Session.sessionKind === 'issued_exact_wallet_session') {
  ed25519Session.operationCredential.token satisfies string;
} else {
  // @ts-expect-error Reused sessions are credential-free at this boundary.
  ed25519Session.operationCredential.token;
}

const activatedInput: PasskeyWalletUnlockInputWithEcdsaActivation = {
  type: 'passkey_assertion',
  challengeId: 'challenge-1',
  webauthn_authentication: credential,
  ed25519SessionRequest: { kind: 'not_requested' },
  walletSessionBudget: null,
  ecdsaSessionPolicy: activationPolicy,
  walletId: 'wallet.testnet',
};

const activatedUnlock = verifyPasskeyWalletUnlock(
  'https://relay.example',
  activatedInput,
  new WalletSessionStatusReadScope(),
);

void activatedUnlock.then((result) => {
  if (result.success) {
    if (result.ecdsaSession.kind === 'router_ab_ecdsa_credential_free_session_activated_v1') {
      const authorization = result.walletSessionAuthorization;
      if (!authorization) throw new Error('credential-free branch must carry exact authorization');
      authorization.operationCredential.token satisfies string;
    } else {
      result.ecdsaSession.session.operation_credential.token satisfies string;
    }
  }
});

const ed25519OnlyInput: PasskeyWalletUnlockInputWithoutEcdsaActivation = {
  type: 'passkey_assertion',
  challengeId: 'challenge-2',
  webauthn_authentication: credential,
  ed25519SessionRequest: { kind: 'requested' },
  walletSessionBudget: { ttlMs: 60_000, remainingUses: 2 },
};

void verifyPasskeyWalletUnlock(
  'https://relay.example',
  ed25519OnlyInput,
  new WalletSessionStatusReadScope(),
).then((result) => {
  if (result.success && result.ed25519Session) {
    result.walletSessionAuthorization.operationCredential.walletSessionId satisfies string;
  }
});
