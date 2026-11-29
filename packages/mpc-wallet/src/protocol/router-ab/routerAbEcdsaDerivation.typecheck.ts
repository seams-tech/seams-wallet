import type { ThresholdEcdsaSessionId } from '../domainIds';
import type {
  RouterAbEcdsaOperationStepUpAuthorizationRequestV1Wire,
  RouterAbEcdsaPostRegistrationSessionActivationResponseV1,
  RouterAbEcdsaPostRegistrationSessionPolicyV1,
  RouterAbEcdsaRegistrationActivationRequestV1,
  RouterAbEcdsaVerifiedClientActivationFactsV1,
} from './routerAbEcdsaDerivation';
import type { RuntimePolicyScope } from '../threshold/signingRootScope';
import type { CorrelationId } from '../../../../shared-ts/src/utils/canonicalPrimitives';
import type { WalletSessionMintId } from '../authorization/capabilityKinds';

declare const thresholdSessionId: ThresholdEcdsaSessionId;
declare const walletSessionMintId: WalletSessionMintId;
declare const runtimePolicyScope: RuntimePolicyScope;
declare const activationResponse: RouterAbEcdsaPostRegistrationSessionActivationResponseV1;
declare const activationCorrelationId: CorrelationId;
declare const clientActivationFacts: RouterAbEcdsaVerifiedClientActivationFactsV1;
declare const passkeyStepUpProof: Extract<
  RouterAbEcdsaOperationStepUpAuthorizationRequestV1Wire['proof'],
  { readonly kind: 'passkey' }
>;

const invalidPasskeyStepUpProof = {
  ...passkeyStepUpProof,
  webauthn_authentication: {
    ...passkeyStepUpProof.webauthn_authentication,
    // @ts-expect-error A passkey step-up assertion cannot carry PRF output on the wire.
    clientExtensionResults: { prf: { results: { first: 'secret' } } },
  },
} satisfies typeof passkeyStepUpProof;
void invalidPasskeyStepUpProof;

const sessionPolicy = {
  threshold_session_id: thresholdSessionId,
  wallet_session_mint_id: walletSessionMintId,
  ttl_ms: 60_000,
  remaining_uses: 2,
  runtime_policy_scope: runtimePolicyScope,
} satisfies RouterAbEcdsaPostRegistrationSessionPolicyV1;
void sessionPolicy;

const registrationActivation = {
  registrationCeremonyId: 'registration-ceremony',
  ecdsa: {
    kind: 'router_ab_ecdsa_registration_activation_v1',
    activationCorrelationId,
    publicFacts: clientActivationFacts,
  },
} satisfies RouterAbEcdsaRegistrationActivationRequestV1;
void registrationActivation;

const missingActivationCorrelation = {
  registrationCeremonyId: 'registration-ceremony',
  // @ts-expect-error Registration activation requires a browser journal correlation.
  ecdsa: {
    kind: 'router_ab_ecdsa_registration_activation_v1',
    publicFacts: clientActivationFacts,
  },
} satisfies RouterAbEcdsaRegistrationActivationRequestV1;
void missingActivationCorrelation;
