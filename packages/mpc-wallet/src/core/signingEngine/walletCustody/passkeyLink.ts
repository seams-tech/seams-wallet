import {
  buildMethodBoundEnvelopeOwnership,
  buildPasskeyCustodyEnvelopeRecord,
  custodyEnvelopeBindingJsonV1,
  buildPasskeyEnvelopeFactor,
  parseEnvelopeRevision,
  parsePasskeyCustodyEnvelopeRecord,
  type PasskeyCustodyEnvelopeRecord,
} from '@shared/passkey-custody';
import { base64UrlDecode } from '@shared/utils/base64';
import {
  parsePasskeyEnvelopeId,
  parseWebAuthnCredentialIdB64u,
  type WalletAuthMethodId,
  type WebAuthnCredentialIdB64u,
} from '@shared/utils/domainIds';
import { secureRandomId } from '@shared/utils/secureRandomId';
import {
  finalizeWalletAddAuthMethod,
  startWalletAddAuthMethod,
  type AddAuthMethodAuth,
  type WalletAddAuthMethodRegistrationOptions,
} from '@/core/rpcClients/relayer/walletRegistration';
import type { RegistrationPasskeyProof } from '@/SeamsWeb/operations/authMethods/passkey/registrationAuthority';
import type { WebAuthnRegistrationCredential } from '@/core/types/webauthn';
import type { WalletCustodyCeremonyTransportPort } from './ceremonyStepRunner';
import { parseResealedEnvelopeResult, type ResealedEnvelopeResult } from './resealedEnvelopeResult';
import type { UnlockedWalletEd25519ExportRootCapabilityV1 } from '../workerManager/workerTypes';

function requireUnlockedCapabilitySource(
  source: WalletCustodySealSourceV1,
): UnlockedWalletEd25519ExportRootCapabilityV1 {
  if (source.kind !== 'unlocked_capability') {
    throw new Error('wallet custody reseal source is not an unlocked capability');
  }
  return source.capability;
}

function requireCredentialId(value: string): WebAuthnCredentialIdB64u {
  const parsed = parseWebAuthnCredentialIdB64u(value);
  if (!parsed.ok)
    throw new Error(`Passkey registration credential id is invalid: ${parsed.error.message}`);
  return parsed.value;
}

/**
 * The passkey that the wallet adds: a new one, or a passkey of the account. The options serve a
 * new one only.
 */
export type PasskeyLinkTarget = (registration: WalletAddAuthMethodRegistrationOptions) => Promise<{
  readonly credential: Pick<WebAuthnRegistrationCredential, 'id' | 'rawId'>;
  readonly proof: RegistrationPasskeyProof;
  readonly prfFirstB64u: string;
}>;

/**
 * Where the seed being resealed comes from.
 *
 * A Passkey source hands over the PRF it just collected. An Email OTP source
 * uses the custody handle already opened by the selected owner session,
 * including VoiceID. The addition costs no factor release and
 * no second one-time code. Either way the worker opens the seed and reseals it;
 * only the door differs.
 */
type WalletCustodySealSourceV1 =
  | { readonly kind: 'factor_secret'; readonly existingFactorSecret: Uint8Array }
  | {
      readonly kind: 'unlocked_capability';
      readonly capability: UnlockedWalletEd25519ExportRootCapabilityV1;
    };

/**
 * Takes the proof and the PRF result of the target passkey, opens the existing wallet seed in the
 * custody worker, and returns ciphertext sealed under the new factor. The
 * seed and both factor secrets stay inside WASM; only the opaque ciphertext
 * crosses back to the caller for the atomic server finalize.
 */
async function createPasskeyCustodyLinkEnvelope(input: {
  readonly registration: WalletAddAuthMethodRegistrationOptions;
  /** The server-allocated target method this envelope will belong to. */
  readonly walletAuthMethodId: WalletAuthMethodId;
  readonly target: PasskeyLinkTarget;
  readonly existingEnvelope: PasskeyCustodyEnvelopeRecord;
  readonly sealSource: WalletCustodySealSourceV1;
  readonly worker: WalletCustodyCeremonyTransportPort;
  readonly nowMs?: () => number;
}): Promise<{
  readonly passkeyProof: RegistrationPasskeyProof;
  readonly custodyEnvelope: PasskeyCustodyEnvelopeRecord;
}> {
  const { credential, proof: passkeyProof, prfFirstB64u } = await input.target(input.registration);
  const credentialId = requireCredentialId(credential.rawId || credential.id);
  const envelopeIdResult = parsePasskeyEnvelopeId(
    secureRandomId('wallet-custody-envelope', 24, 'wallet custody envelope ids'),
  );
  if (!envelopeIdResult.ok) throw new Error(envelopeIdResult.error.message);
  const factor = buildPasskeyEnvelopeFactor({
    rpId: input.registration.rpId,
    credentialIdB64u: credentialId,
  });
  const ownership = buildMethodBoundEnvelopeOwnership(input.walletAuthMethodId);
  const replacementBindingJson = custodyEnvelopeBindingJsonV1({
    walletId: input.existingEnvelope.walletId,
    envelopeId: envelopeIdResult.value,
    factor,
    envelopeRevision: parseEnvelopeRevision(1),
    binding: input.existingEnvelope.binding,
    ownership,
  });
  const replacementFactorSecret = base64UrlDecode(prfFirstB64u);
  const existingFactorSecret =
    input.sealSource.kind === 'factor_secret'
      ? input.sealSource.existingFactorSecret.slice()
      : null;
  let resealed: ResealedEnvelopeResult;
  try {
    const result =
      existingFactorSecret === null
        ? await input.worker.requestOperation({
            kind: 'walletCustodyCeremony',
            request: {
              type: 'resealWalletCustodyFromUnlockedCapability',
              payload: {
                capability: requireUnlockedCapabilitySource(input.sealSource),
                replacementEnvelopeBindingJson: replacementBindingJson,
                replacementFactorSecret: replacementFactorSecret.buffer,
              },
              transfer: [replacementFactorSecret.buffer],
            },
          })
        : await input.worker.requestOperation({
            kind: 'walletCustodyCeremony',
            request: {
              type: 'linkWalletCustodyPasskey',
              payload: {
                existingEnvelope: input.existingEnvelope,
                existingFactorSecret: existingFactorSecret.buffer,
                replacementEnvelopeBindingJson: replacementBindingJson,
                replacementFactorSecret: replacementFactorSecret.buffer,
              },
              transfer: [existingFactorSecret.buffer, replacementFactorSecret.buffer],
            },
          });
    resealed = parseResealedEnvelopeResult(result);
  } finally {
    /* Transferred buffers are detached; zeroing one throws. */
    if (existingFactorSecret && existingFactorSecret.byteLength > 0) existingFactorSecret.fill(0);
    if (replacementFactorSecret.byteLength > 0) replacementFactorSecret.fill(0);
  }
  const nowMs = (input.nowMs ?? Date.now)();
  return {
    passkeyProof,
    custodyEnvelope: parsePasskeyCustodyEnvelopeRecord(
      buildPasskeyCustodyEnvelopeRecord({
        envelopeId: envelopeIdResult.value,
        walletId: input.existingEnvelope.walletId,
        ownership,
        binding: input.existingEnvelope.binding,
        factor,
        envelopeRevision: parseEnvelopeRevision(1),
        nonceB64u: resealed.nonceB64u,
        sealedCustodySecretB64u: resealed.sealedCustodySecretB64u,
        ciphertextDigestB64u: resealed.ciphertextDigestB64u,
        aadHashB64u: resealed.aadHashB64u,
        lifecycle: { state: 'active', activatedAtMs: nowMs },
        createdAtMs: nowMs,
        updatedAtMs: nowMs,
      }),
    ),
  };
}

/** Complete add-passkey custody linking from the browser boundary. */
export async function linkWalletPasskeyCustody(input: {
  readonly relayerUrl: string;
  readonly walletId: Parameters<typeof startWalletAddAuthMethod>[0]['walletId'];
  readonly addAuthMethodIntentGrant: Parameters<
    typeof startWalletAddAuthMethod
  >[0]['addAuthMethodIntentGrant'];
  readonly addAuthMethodIntentDigestB64u: string;
  readonly intent: Parameters<typeof startWalletAddAuthMethod>[0]['intent'];
  readonly auth: AddAuthMethodAuth;
  readonly sealSource: WalletCustodySealSourceV1;
  readonly walletAuthMethodId: WalletAuthMethodId;
  readonly worker: WalletCustodyCeremonyTransportPort;
  readonly target: PasskeyLinkTarget;
  readonly nowMs?: () => number;
}): Promise<{ readonly finalized: Awaited<ReturnType<typeof finalizeWalletAddAuthMethod>> }> {
  const started = await startWalletAddAuthMethod({
    relayerUrl: input.relayerUrl,
    walletId: input.walletId,
    addAuthMethodIntentGrant: input.addAuthMethodIntentGrant,
    addAuthMethodIntentDigestB64u: input.addAuthMethodIntentDigestB64u,
    intent: input.intent,
    auth: input.auth,
    authority: { kind: 'passkey' },
  });
  if (!started.custodyEnvelope || !started.registration) {
    throw new Error(
      'Passkey add-auth-method start omitted custody envelope or registration options',
    );
  }
  const linked = await createPasskeyCustodyLinkEnvelope({
    registration: started.registration,
    walletAuthMethodId: input.walletAuthMethodId,
    existingEnvelope: started.custodyEnvelope,
    sealSource: input.sealSource,
    worker: input.worker,
    target: input.target,
    nowMs: input.nowMs,
  });
  const finalized = await finalizeWalletAddAuthMethod({
    relayerUrl: input.relayerUrl,
    walletId: input.walletId,
    addAuthMethodCeremonyId: started.addAuthMethodCeremonyId,
    passkeyProof: linked.passkeyProof,
    custodyEnvelope: linked.custodyEnvelope,
  });
  return { finalized };
}
