import type { VoiceIdOperationAssertion } from '@protocol/authorization/voiceIdDeviceAssertion';
import { parseWalletAuthMethodId } from '@protocol/domainIds';
import { parseDigestB64u } from '@shared/utils/canonicalPrimitives';
import type { ConfirmUIUpdate } from '../../ui/confirm-ui-types';
import { toWalletId } from '@/core/signingEngine/interfaces/ecdsaChainTarget';
import { walletWebAuthnChallengeB64u } from '@protocol/walletAudience';
import { reviewAdmissionForBinding } from '../../transactionReviewAdmission';
import type { UiConfirmContext } from '../../uiConfirm.types';
import type { NormalizedConfirmationConfig } from '@/core/types/confirmationConfig';
import type { UserConfirmSecurityContext } from '@/core/types';
import type { ThemeMode } from '@/core/types/seams';
import type {
  NearFundingRequest,
  NearTransactionContextReady,
  NearTransactionReadiness,
} from '@/core/signingEngine/nonce/nearTransactionReadiness';
import {
  collectAuthenticationCredentialForChallengeB64u,
  collectAuthenticationCredentialForWalletChallengeB64u,
} from '@/core/signingEngine/webauthnAuth/credentials/collectAuthenticationCredentialForChallengeB64u';
import {
  UserConfirmationType,
  type TransactionSummary,
  type SigningUserConfirmRequest,
  type IntentDigestUserConfirmRequest,
  type WebAuthnChallenge,
} from '@/core/signingEngine/stepUpConfirmation/channel/confirmTypes';
import {
  SigningAuthPlanKind,
  type SigningAuthMode,
  type SigningAuthPlanKind as SigningAuthPlanKindType,
} from '@/core/signingEngine/stepUpConfirmation/types';
import {
  isUserCancelledUserConfirm,
  ERROR_MESSAGES,
  sendConfirmProgress,
  type UserConfirmResponsePort,
} from '@/core/signingEngine/stepUpConfirmation/channel/confirmCommon';
import {
  getNearAccountId,
  getIntentDigest,
  getSigningAuthMode,
  getTxCount,
  getSignTransactionPayload,
  getSignIntentDigestSubject,
} from './adapters/request';
import { toError } from '@shared/utils/errors';
import {
  createConfirmSession,
  createConfirmTxFlowAdapters,
  type NearContextFetchResult,
} from './adapters/adapters';
import type { ConfirmUISurfaceSource } from '../../ui/confirm-ui';
import { computeUiIntentDigestFromNep413 } from '@/utils/intentDigest';
import {
  clearIntentDigestPreparation,
  consumeIntentDigestPreparation,
  PENDING_CHALLENGE_B64U,
  PENDING_INTENT_DIGEST,
  type IntentDigestPreparationResult,
} from '@/core/signingEngine/stepUpConfirmation/intentDigestPreparation';
import {
  ConfirmationRefusal,
  consumeConfirmationReadiness,
} from '@/core/signingEngine/uiConfirm/confirmationReadinessRegistry';
import {
  formatNearAccountFundingNotice,
  formatNearAccountFundingProgressNotice,
} from '@/core/signingEngine/uiConfirm/nearFundingNotice';
import {
  walletSessionFailureFromError,
  type WalletSessionFailure,
} from '@/core/signingEngine/session/lifecycle/walletSessionFailure';
import {
  SigningOperationInteractionEventKind,
  isSigningOperationReviewApprovedStateKind,
  type SigningOperationConfirmationStateKind,
  type SigningOperationInteractionEvent,
} from '@/core/signingEngine/flows/shared/signingStateMachine';

const TOUCH_CONFIRM_PROGRESS_PHASE = {
  CONFIRMATION_COMPLETE: 'confirmation.complete',
  PASSKEY_PROMPT_STARTED: 'auth.passkey.prompt.started',
  PASSKEY_PROMPT_SUCCEEDED: 'auth.passkey.prompt.succeeded',
} as const;

function sendConfirmationCancelledProgress(
  worker: UserConfirmResponsePort,
  requestId: string,
  message: string | undefined,
): void {
  sendConfirmProgress(worker, {
    requestId,
    step: 2,
    phase: TOUCH_CONFIRM_PROGRESS_PHASE.CONFIRMATION_COMPLETE,
    status: 'failed',
    message: message || ERROR_MESSAGES.cancelled,
  });
}

function getTransactionSigningAuthMode(request: SigningUserConfirmRequest) {
  if (request.type === UserConfirmationType.SIGN_TRANSACTION) {
    return getSigningAuthMode(request) ?? 'webauthn';
  }
  if (request.type === UserConfirmationType.SIGN_NEP413_MESSAGE) {
    return getSigningAuthMode(request) ?? 'webauthn';
  }
  return 'webauthn';
}

export function shouldRenderNearTransactionReview(args: {
  signingOperationStateKind: SigningOperationConfirmationStateKind;
  signingAuthMode: SigningAuthMode;
}): boolean {
  return (
    !isSigningOperationReviewApprovedStateKind(args.signingOperationStateKind) ||
    args.signingAuthMode === 'emailOtp'
  );
}

function requireSigningOperationInteractionCallback(
  callback: ((event: SigningOperationInteractionEvent) => void) | undefined,
): (event: SigningOperationInteractionEvent) => void {
  if (!callback) {
    throw new Error('NEAR transaction signing lifecycle callback is required');
  }
  return callback;
}

type NearSigningReadinessMode =
  | {
      kind: 'transaction_access_key';
    }
  | {
      kind: 'signature_only';
    };

type WalletSessionExpiredConfirmationOutcome = {
  readonly kind: 'wallet_session_expired';
  readonly failure: Extract<WalletSessionFailure, { readonly kind: 'expired' }>;
};

/** A readiness ends the open card before the person decides. */
type ReadinessEndedConfirmationOutcome =
  | WalletSessionExpiredConfirmationOutcome
  | { readonly kind: 'refused'; readonly error: string };

type ConfirmationPromptDecision = {
  confirmed: boolean;
  error?: string;
  otpCode?: string;
  emailOtpChallengeId?: string;
};

function keepPromisePending(): void {}

function pendingPromise<T>(): Promise<T> {
  return new Promise<T>(keepPromisePending);
}

function readinessCompletedWithoutExpiry(): Promise<never> {
  return pendingPromise();
}

function readinessFailedWithPossibleEnd(
  error: unknown,
): ReadinessEndedConfirmationOutcome | Promise<never> {
  if (error instanceof ConfirmationRefusal) return { kind: 'refused', error: error.message };
  const failure = walletSessionFailureFromError(error);
  if (failure?.kind === 'expired') {
    return {
      kind: 'wallet_session_expired',
      failure,
    };
  }
  return pendingPromise();
}

function waitForReadinessEnd(
  readiness: Promise<unknown>,
): Promise<ReadinessEndedConfirmationOutcome> {
  return readiness.then(readinessCompletedWithoutExpiry, readinessFailedWithPossibleEnd);
}

function isReadinessEndedConfirmationOutcome(
  value:
    | ReadinessEndedConfirmationOutcome
    | {
        confirmed: boolean;
        error?: string;
        otpCode?: string;
        emailOtpChallengeId?: string;
      },
): value is ReadinessEndedConfirmationOutcome {
  return 'kind' in value;
}

function resolveNearSigningReadinessMode(args: {
  request: SigningUserConfirmRequest;
  transactionSummary: TransactionSummary;
}): NearSigningReadinessMode {
  if (args.request.type === UserConfirmationType.SIGN_NEP413_MESSAGE) {
    return { kind: 'signature_only' };
  }
  if (
    args.request.type === UserConfirmationType.SIGN_TRANSACTION &&
    args.transactionSummary.type === 'delegateAction'
  ) {
    return { kind: 'signature_only' };
  }
  return { kind: 'transaction_access_key' };
}

function nearRpcFailureMessage(args: Extract<NearContextFetchResult, { kind: 'failed' }>): string {
  if (args.error === 'NEAR_ACCOUNT_LOOKUP_FAILED') {
    return args.details || 'NEAR account access-key lookup failed.';
  }
  return args.details
    ? `${ERROR_MESSAGES.nearRpcFailed}: ${args.details}`
    : ERROR_MESSAGES.nearRpcFailed;
}

function buildNearContextFetchInput(args: {
  request: SigningUserConfirmRequest;
  usesNeeded: number;
  readinessMode: NearSigningReadinessMode;
}): NearFundingRequest | undefined {
  if (args.readinessMode.kind !== 'transaction_access_key') return undefined;
  if (args.request.type !== UserConfirmationType.SIGN_TRANSACTION) {
    throw new Error('NEAR transaction readiness requires a transaction confirmation request');
  }
  const payload = getSignTransactionPayload(args.request);
  if (payload.signingKind !== 'transaction') {
    throw new Error('NEAR transaction readiness cannot use a delegate confirmation payload');
  }
  const fundingRequest = payload.nearFundingRequest;
  if (fundingRequest.signatureUses !== args.usesNeeded) {
    throw new Error('NEAR funding request signature use count does not match confirmation request');
  }
  return fundingRequest;
}

type NearReadinessDecisionFields =
  | {
      nearTransactionReadiness: NearTransactionReadiness;
      transactionContext?: never;
      nonceLeases?: never;
    }
  | {
      nearTransactionReadiness?: never;
      transactionContext?: never;
      nonceLeases?: never;
    };

function nearReadinessDecisionFields(
  readiness: NearTransactionReadiness | undefined,
): NearReadinessDecisionFields {
  return readiness ? { nearTransactionReadiness: readiness } : {};
}

function normalizeSixDigitOtpCode(value: unknown): string {
  const code = String(value || '')
    .replace(/\D/g, '')
    .slice(0, 6);
  if (!/^\d{6}$/.test(code)) {
    throw new Error('Enter the 6-digit Email OTP code to continue');
  }
  return code;
}

function assertPasskeyCredentialLookupAllowed(args: {
  stage: 'transaction_prompt' | 'intent_digest_prompt';
  subjectId: string;
  requestId: string;
  signingAuthPlanKind: SigningAuthPlanKindType;
}): void {
  if (args.signingAuthPlanKind !== SigningAuthPlanKind.EmailOtpReauth) return;
  console.warn(
    '[SigningEngine][ui-confirm] Email OTP auth plan reached passkey credential lookup',
    {
      stage: args.stage,
      subjectId: args.subjectId,
      requestId: args.requestId,
      signingAuthPlanKind: args.signingAuthPlanKind,
    },
  );
  throw new Error('[SigningEngine] passkey_lookup_for_email_otp');
}

function cancelNearOperationStepUpPreparation(args: {
  ctx: UiConfirmContext;
  requestId: string;
  preparation:
    | Awaited<ReturnType<UiConfirmContext['operationStepUpPreparation']['prepare']>>
    | undefined;
}): void {
  args.ctx.operationStepUpPreparation.cancel({
    requestId: args.requestId,
    ...(args.preparation ? { handle: args.preparation.handle } : {}),
  });
}

// The pending placeholder exists only so the confirmation UI can mount before
// the operation is prepared. It is never a signable challenge: any path that
// still holds it after preparation must fail closed rather than authenticate
// over unbound bytes.
function requireBoundChallengeB64u(value: unknown): string {
  const challenge = String(value || '').trim();
  return !challenge || challenge === PENDING_CHALLENGE_B64U ? '' : challenge;
}

function resolveTypedWebAuthnChallenge(args: {
  webauthnChallenge?: WebAuthnChallenge;
  defaultChallengeB64u: string;
  requireTypedChallenge: boolean;
}): string {
  const defaultChallengeB64u = requireBoundChallengeB64u(args.defaultChallengeB64u);
  if (!args.webauthnChallenge) {
    if (args.requireTypedChallenge) {
      throw new Error('Missing typed WebAuthn challenge for passkey signing flow');
    }
    return defaultChallengeB64u;
  }

  // An intent-digest challenge is a placeholder until the operation preparation replaces it;
  // falling back to the resolved (prepared) challenge keeps WebAuthn bound to the exact
  // prepared operation.
  return requireBoundChallengeB64u(args.webauthnChallenge.challengeB64u) || defaultChallengeB64u;
}

export async function handleTransactionSigningFlow(
  ctx: UiConfirmContext,
  request: SigningUserConfirmRequest,
  worker: UserConfirmResponsePort,
  opts: {
    confirmationConfig: NormalizedConfirmationConfig;
    transactionSummary: TransactionSummary;
    theme: ThemeMode;
    surface: ConfirmUISurfaceSource;
    onSigningOperationInteractionEvent?: (event: SigningOperationInteractionEvent) => void;
    onNearTransactionContextReady?: (readiness: NearTransactionContextReady) => void;
  },
): Promise<void> {
  const reviewAdmission = reviewAdmissionForBinding(ctx.surfaceMeasurementBinding);
  const { confirmationConfig, transactionSummary, theme, surface } = opts;
  const adapters = createConfirmTxFlowAdapters(ctx);
  const session = createConfirmSession({
    adapters,
    worker,
    request,
    confirmationConfig,
    transactionSummary,
    theme,
    surface,
  });
  const nearAccountId = getNearAccountId(request);
  let operationStepUpPreparation:
    | Awaited<ReturnType<UiConfirmContext['operationStepUpPreparation']['prepare']>>
    | undefined;
  let resolvedIntentDigestForResponse = String(getIntentDigest(request) || '').trim() || undefined;
  if (resolvedIntentDigestForResponse === PENDING_INTENT_DIGEST) {
    resolvedIntentDigestForResponse = undefined;
  }
  try {
    const signingAuthMode = getTransactionSigningAuthMode(request);
    const signTransactionPayload =
      request.type === UserConfirmationType.SIGN_TRANSACTION
        ? getSignTransactionPayload(request)
        : null;
    const nearTransactionReviewPayload =
      signTransactionPayload?.signingKind === 'transaction' ? signTransactionPayload : null;
    const notifySigningOperationInteraction = nearTransactionReviewPayload
      ? requireSigningOperationInteractionCallback(opts.onSigningOperationInteractionEvent)
      : null;
    const reviewAlreadyApproved = nearTransactionReviewPayload
      ? isSigningOperationReviewApprovedStateKind(
          nearTransactionReviewPayload.signingOperationStateKind,
        )
      : false;
    const reviewPromptRequired = nearTransactionReviewPayload
      ? shouldRenderNearTransactionReview({
          signingOperationStateKind: nearTransactionReviewPayload.signingOperationStateKind,
          signingAuthMode,
        })
      : true;
    const usesNeeded = getTxCount(request);
    const intentPreparation =
      request.type === UserConfirmationType.SIGN_TRANSACTION
        ? consumeIntentDigestPreparation(request.requestId)
        : undefined;
    let resolvedIntentDigest =
      request.type === UserConfirmationType.SIGN_TRANSACTION
        ? String(getIntentDigest(request) || '').trim() || undefined
        : request.type === UserConfirmationType.SIGN_NEP413_MESSAGE
          ? String(
              await computeUiIntentDigestFromNep413({
                nearAccountId,
                recipient: request.payload.recipient,
                message: request.payload.message,
              }),
            ).trim() || undefined
          : undefined;
    if (resolvedIntentDigest === PENDING_INTENT_DIGEST) {
      resolvedIntentDigest = undefined;
    }
    let resolvedChallengeB64u = resolvedIntentDigest;
    resolvedIntentDigestForResponse = resolvedIntentDigest;
    const readinessMode = resolveNearSigningReadinessMode({ request, transactionSummary });
    const nearContextFetchInput = buildNearContextFetchInput({
      request,
      usesNeeded,
      readinessMode,
    });
    const nearContextPromise = nearContextFetchInput
      ? adapters.near.fetchNearContext(nearContextFetchInput)
      : undefined;

    // 2) Mount confirmer immediately while any required readiness work is in flight.
    const rpId = adapters.security.getRpId();
    const baseSecurityContext: Partial<UserConfirmSecurityContext> | undefined = rpId
      ? { rpId }
      : undefined;
    let resolvePromptReady: (() => void) | undefined;
    const promptReady = new Promise<void>((resolve) => {
      resolvePromptReady = resolve;
    });
    let decisionResolved = false;
    let nearContextFailed = false;
    const confirmationReadiness = consumeConfirmationReadiness(request.requestId);
    let confirmationReadinessPending = !!confirmationReadiness;
    const confirmationReadinessPromise = confirmationReadiness
      ? Promise.resolve(confirmationReadiness.promise)
      : undefined;
    const readinessEndPromise = confirmationReadinessPromise
      ? waitForReadinessEnd(confirmationReadinessPromise)
      : undefined;
    const markPromptReady = () => {
      resolvePromptReady?.();
      resolvePromptReady = undefined;
    };
    if (signingAuthMode === 'emailOtp') {
      notifySigningOperationInteraction?.({
        kind: SigningOperationInteractionEventKind.AuthenticationStarted,
      });
    }
    const promptDecisionPromise: Promise<ConfirmationPromptDecision> = reviewPromptRequired
      ? session.promptUser({
          securityContext: baseSecurityContext,
          // The transaction summary already contains every fact the user reviews.
          // Exact nonce, session, and challenge preparation continues concurrently
          // and is awaited below before authentication or signing can proceed.
          loading: false,
          onMounted: () => {
            markPromptReady();
            if (confirmationReadinessPending) session.updateUI({ preparing: true });
          },
        })
      : Promise.resolve({ confirmed: true });
    if (reviewPromptRequired) {
      void promptDecisionPromise.finally(markPromptReady);
    } else {
      markPromptReady();
    }

    let nearRpcResolved: NearContextFetchResult | undefined;
    const applyPreparedIntentData = (prepared: IntentDigestPreparationResult): void => {
      const preparedIntentDigest = String(prepared.intentDigest || '').trim();
      const preparedChallengeB64u = String(prepared.challengeB64u || '').trim();
      if (preparedIntentDigest) {
        resolvedIntentDigest = preparedIntentDigest;
        resolvedIntentDigestForResponse = preparedIntentDigest;
      }
      if (preparedChallengeB64u) {
        resolvedChallengeB64u = preparedChallengeB64u;
      }
    };
    const applyPreparedIntentToUi = (prepared: IntentDigestPreparationResult): void => {
      applyPreparedIntentData(prepared);
      session.updateUI({
        ...(prepared.displayModel ? { model: prepared.displayModel } : {}),
        ...(prepared.title ? { title: prepared.title } : {}),
        ...(prepared.body ? { body: prepared.body } : {}),
        loading: false,
      });
    };

    const preparedIntentPromise = intentPreparation
      ? (async () => {
          await promptReady;
          return await intentPreparation;
        })()
      : undefined;
    if (preparedIntentPromise) {
      void preparedIntentPromise
        .then((prepared) => {
          if (decisionResolved) return;
          applyPreparedIntentToUi(prepared);
        })
        .catch((error: unknown) => {
          if (decisionResolved) return;
          session.updateUI({
            loading: false,
            errorMessage: String(toError(error)?.message || error || 'Failed to prepare intent'),
          });
        });
    }
    if (confirmationReadinessPromise) {
      void confirmationReadinessPromise
        .then(async () => {
          confirmationReadinessPending = false;
          await promptReady;
          if (decisionResolved) return;
          session.updateUI({ preparing: false });
        })
        .catch(async (error: unknown) => {
          confirmationReadinessPending = false;
          await promptReady;
          // A refusal closes the card through the decision race below.
          if (decisionResolved || error instanceof ConfirmationRefusal) return;
          if (nearContextFailed) {
            session.updateUI({ preparing: false });
            return;
          }
          const message = String(
            toError(error)?.message || 'NEAR signing session could not be finalized',
          );
          session.updateUI({
            preparing: false,
            errorMessage: `NEAR signing session could not be finalized: ${message}`,
          });
        });
    }
    if (nearContextPromise) {
      void nearContextPromise.then(async (nearRpc) => {
        nearRpcResolved = nearRpc;
        await promptReady;
        if (nearRpc.kind === 'failed') {
          nearContextFailed = true;
          if (decisionResolved) return;
          session.updateUI({
            loading: false,
            errorMessage: nearRpcFailureMessage(nearRpc),
          });
          return;
        }
        nearContextFailed = false;
        if (nearRpc.readiness.kind === 'funding_required') {
          if (decisionResolved) return;
          session.updateUI({
            loading: false,
            body: formatNearAccountFundingNotice(
              String(nearRpc.readiness.request.subject.nearAccountId),
            ),
            errorMessage: '',
            confirmText: 'Fund account',
          });
          return;
        }
        session.setNonceLeases(nearRpc.reservedNonceLeases);
        if (!decisionResolved) opts.onNearTransactionContextReady?.(nearRpc.readiness);
        const transactionContext = nearRpc.readiness.transactionContext;
        const securityContext: Partial<UserConfirmSecurityContext> | undefined = rpId
          ? {
              rpId,
              blockHeight: transactionContext.txBlockHeight,
              blockHash: transactionContext.txBlockHash,
            }
          : undefined;
        if (decisionResolved) return;
        session.updateUI({
          securityContext,
          loading: false,
        });
      });
    }

    // Ordering matters: resolve user decision first so "Cancel" can close immediately
    // even while context/digest preparation is still running. Confirmed flows wait below.
    const promptDecisionOrExpiry = readinessEndPromise
      ? await Promise.race([promptDecisionPromise, readinessEndPromise])
      : await promptDecisionPromise;
    decisionResolved = true;
    if (isReadinessEndedConfirmationOutcome(promptDecisionOrExpiry)) {
      cancelNearOperationStepUpPreparation({
        ctx,
        requestId: request.requestId,
        preparation: operationStepUpPreparation,
      });
      return session.confirmAndCloseModal({
        requestId: request.requestId,
        intentDigest: resolvedIntentDigestForResponse,
        confirmed: false,
        ...(promptDecisionOrExpiry.kind === 'refused'
          ? { error: promptDecisionOrExpiry.error }
          : { walletSessionFailure: promptDecisionOrExpiry.failure }),
      });
    }
    const { confirmed, error: uiError, otpCode, emailOtpChallengeId } = promptDecisionOrExpiry;
    if (!confirmed) {
      sendConfirmationCancelledProgress(worker, request.requestId, uiError);
      cancelNearOperationStepUpPreparation({
        ctx,
        requestId: request.requestId,
        preparation: operationStepUpPreparation,
      });
      return session.confirmAndCloseModal({
        requestId: request.requestId,
        intentDigest: resolvedIntentDigestForResponse,
        confirmed: false,
        error: uiError,
      });
    }
    if (notifySigningOperationInteraction && !reviewAlreadyApproved) {
      notifySigningOperationInteraction({
        kind: SigningOperationInteractionEventKind.ReviewApproved,
      });
      // A VoiceID step-up runs its voice check in this card, so the card stays until it ends.
      if (signingAuthMode !== 'voiceId') session.dismissReviewSurface();
    }

    const nearRpc = nearContextPromise ? nearRpcResolved || (await nearContextPromise) : undefined;
    let nearTransactionReadiness: NearTransactionReadiness | undefined;
    if (nearContextPromise) {
      if (!nearRpc || nearRpc.kind === 'failed') {
        const failure = nearRpc || {
          kind: 'failed' as const,
          error: 'NEAR_CONTEXT_UNAVAILABLE' as const,
          details: 'NEAR transaction readiness did not resolve',
        };
        console.error('[SigningFlow] fetchNearContext failed', failure);
        cancelNearOperationStepUpPreparation({
          ctx,
          requestId: request.requestId,
          preparation: operationStepUpPreparation,
        });
        return session.confirmAndCloseModal({
          requestId: request.requestId,
          intentDigest: resolvedIntentDigestForResponse,
          confirmed: false,
          error: nearRpcFailureMessage(failure),
        });
      }
      nearTransactionReadiness = nearRpc.readiness;
      if (nearRpc.readiness.kind === 'context_ready') {
        session.setNonceLeases(nearRpc.reservedNonceLeases);
      }
    }

    if (preparedIntentPromise) {
      const prepared = await preparedIntentPromise;
      applyPreparedIntentData(prepared);
    }

    if (confirmationReadinessPromise) {
      try {
        await confirmationReadinessPromise;
      } catch (error: unknown) {
        const message = String(
          toError(error)?.message || 'NEAR signing session could not be finalized',
        );
        cancelNearOperationStepUpPreparation({
          ctx,
          requestId: request.requestId,
          preparation: operationStepUpPreparation,
        });
        return session.confirmAndCloseModal({
          requestId: request.requestId,
          intentDigest: resolvedIntentDigestForResponse,
          confirmed: false,
          error:
            error instanceof ConfirmationRefusal
              ? message
              : `NEAR signing session could not be finalized: ${message}`,
        });
      }
    }
    if (
      signingAuthMode !== 'warmSession' &&
      nearTransactionReadiness?.kind === 'funding_required' &&
      nearContextFetchInput
    ) {
      // A step-up assertion signs the digest of the prepared operation — nonce
      // and block hash included — so an unfunded implicit account must be
      // funded HERE, after the user's confirm click and before the assertion.
      // The signing side registered the funder (it holds the Wallet Session and
      // the request-integrity checks); it funds and hands back the reserved
      // context, and this flow proceeds down the unchanged context_ready route.
      // Warm sessions never take this branch: their authorization is not
      // context-bound, so the signing side funds after the confirmation returns.
      //
      // This is the one step that can take seconds, so say what is happening —
      // otherwise the prompt reads "needs funding" beside a bare spinner and a
      // legitimate wait looks like a hang.
      session.updateUI({
        body: formatNearAccountFundingProgressNotice(
          String(nearTransactionReadiness.request.subject.nearAccountId),
        ),
        errorMessage: '',
        loading: true,
      });
      let funded: Awaited<ReturnType<UiConfirmContext['nearImplicitAccountFunding']['fund']>>;
      try {
        funded = await ctx.nearImplicitAccountFunding.fund({
          requestId: request.requestId,
          request: nearTransactionReadiness.request,
        });
      } catch (error: unknown) {
        cancelNearOperationStepUpPreparation({
          ctx,
          requestId: request.requestId,
          preparation: operationStepUpPreparation,
        });
        return session.confirmAndCloseModal({
          requestId: request.requestId,
          intentDigest: resolvedIntentDigestForResponse,
          confirmed: false,
          error: `NEAR account funding failed: ${String(toError(error)?.message || error)}`,
        });
      }
      nearTransactionReadiness = funded.readiness;
      session.setNonceLeases(funded.reservedNonceLeases);
    }
    if (signingAuthMode !== 'warmSession' && nearTransactionReadiness?.kind === 'context_ready') {
      const fundingRequest = buildNearContextFetchInput({
        request,
        usesNeeded,
        readinessMode,
      });
      if (!fundingRequest) {
        throw new Error('Operation step-up requires exact NEAR operation facts');
      }
      operationStepUpPreparation = await ctx.operationStepUpPreparation.prepare({
        kind: 'near_transaction',
        requestId: request.requestId,
        transactionContext: nearTransactionReadiness.transactionContext,
        operationId: fundingRequest.operation.operationId,
        operationFingerprint: fundingRequest.operation.operationFingerprint,
        displayDigest: String(resolvedIntentDigestForResponse || '').trim(),
      });
    } else if (signingAuthMode !== 'warmSession' && readinessMode.kind === 'signature_only') {
      operationStepUpPreparation = await ctx.operationStepUpPreparation.prepare({
        kind: 'near_signature_only',
        requestId: request.requestId,
        displayDigest: String(resolvedIntentDigestForResponse || '').trim(),
      });
    }
    if (signingAuthMode === 'emailOtp') {
      notifySigningOperationInteraction?.({
        kind: SigningOperationInteractionEventKind.AuthenticationCompleted,
      });
      session.confirmAndCloseModal({
        requestId: request.requestId,
        intentDigest: resolvedIntentDigestForResponse,
        confirmed: true,
        otpCode: normalizeSixDigitOtpCode(otpCode),
        ...(emailOtpChallengeId ? { emailOtpChallengeId } : {}),
        ...(operationStepUpPreparation ? { operationStepUpPreparation } : {}),
        ...nearReadinessDecisionFields(nearTransactionReadiness),
      });
      return;
    }

    // 4) Warm session: skip WebAuthn (seed/token handled by caller).
    if (signingAuthMode === 'warmSession') {
      session.confirmAndCloseModal({
        requestId: request.requestId,
        intentDigest: resolvedIntentDigestForResponse,
        confirmed: true,
        ...nearReadinessDecisionFields(nearTransactionReadiness),
      });
      return;
    }

    if (signingAuthMode === 'voiceId') {
      if (!operationStepUpPreparation) {
        throw new Error('A VoiceID step-up requires the operation challenge');
      }
      notifySigningOperationInteraction?.({
        kind: SigningOperationInteractionEventKind.AuthenticationStarted,
      });
      const voiceIdAssertion = await confirmVoiceIdStepUpInCard({
        ctx,
        session,
        plan: request.payload.signingAuthPlan,
        walletId: request.payload.walletId,
        operationKind: 'near.sign',
        challengeB64u: operationStepUpPreparation.challengeB64u,
      });
      notifySigningOperationInteraction?.({
        kind: SigningOperationInteractionEventKind.AuthenticationCompleted,
      });
      session.confirmAndCloseModal({
        requestId: request.requestId,
        intentDigest: resolvedIntentDigestForResponse,
        confirmed: true,
        voiceIdAssertion,
        operationStepUpPreparation,
        ...nearReadinessDecisionFields(nearTransactionReadiness),
      });
      return;
    }

    // 5) Collect authentication credential.
    assertPasskeyCredentialLookupAllowed({
      stage: 'transaction_prompt',
      subjectId: nearAccountId,
      requestId: request.requestId,
      signingAuthPlanKind: request.payload.signingAuthPlan.kind,
    });
    const challengeB64u =
      operationStepUpPreparation?.challengeB64u ||
      resolveTypedWebAuthnChallenge({
        webauthnChallenge: request.payload.webauthnChallenge,
        defaultChallengeB64u: String(resolvedChallengeB64u || '').trim(),
        requireTypedChallenge:
          request.payload.signingAuthPlan.kind === SigningAuthPlanKind.PasskeyReauth &&
          Boolean(request.payload.webauthnChallenge),
      });
    if (!challengeB64u) {
      throw new Error('Missing WebAuthn challenge digest for signing flow');
    }
    notifySigningOperationInteraction?.({
      kind: SigningOperationInteractionEventKind.AuthenticationStarted,
    });
    const serializedCredential = await collectAuthenticationCredentialForWalletChallengeB64u({
      credentialStore: ctx.webauthnCredentialStore,
      touchIdPrompt: ctx.touchIdPrompt,
      onBeforePrompt: reviewAdmission?.beforeCredential,
      cancellation: reviewAdmission
        ? { kind: 'abort_signal', signal: reviewAdmission.abortController.signal }
        : { kind: 'none' },
      walletId: request.payload.walletId,
      challengeB64u: await walletWebAuthnChallengeB64u(challengeB64u),
    });
    reviewAdmission?.afterCredential();
    notifySigningOperationInteraction?.({
      kind: SigningOperationInteractionEventKind.AuthenticationCompleted,
    });

    // 6) Respond; keep nonces reserved for worker to use
    session.confirmAndCloseModal({
      requestId: request.requestId,
      intentDigest: resolvedIntentDigestForResponse,
      confirmed: true,
      credential: serializedCredential,
      ...(operationStepUpPreparation ? { operationStepUpPreparation } : {}),
      ...nearReadinessDecisionFields(nearTransactionReadiness),
    });
  } catch (err: unknown) {
    cancelNearOperationStepUpPreparation({
      ctx,
      requestId: request.requestId,
      preparation: operationStepUpPreparation,
    });
    // Treat TouchID/FaceID cancellation and related errors as a negative decision
    const cancelled = isUserCancelledUserConfirm(err);
    const msg = String(toError(err)?.message || err || '');
    if (cancelled) {
      window.parent?.postMessage({ type: 'WALLET_UI_CLOSED' }, '*');
    }
    const isWrongPasskeyError = /multiple passkeys \\(devicenumbers\\) for account/i.test(msg);
    return session.confirmAndCloseModal({
      requestId: request.requestId,
      intentDigest: resolvedIntentDigestForResponse,
      confirmed: false,
      error: cancelled
        ? ERROR_MESSAGES.cancelled
        : isWrongPasskeyError
          ? msg
          : msg || ERROR_MESSAGES.collectCredentialsFailed,
    });
  }
}

function getIntentDigestSigningAuthMode(request: IntentDigestUserConfirmRequest) {
  return getSigningAuthMode(request) ?? 'webauthn';
}

export async function handleIntentDigestSigningFlow(
  ctx: UiConfirmContext,
  request: IntentDigestUserConfirmRequest,
  worker: UserConfirmResponsePort,
  opts: {
    confirmationConfig: NormalizedConfirmationConfig;
    transactionSummary: TransactionSummary;
    theme: ThemeMode;
    surface: ConfirmUISurfaceSource;
  },
): Promise<void> {
  const reviewAdmission = reviewAdmissionForBinding(ctx.surfaceMeasurementBinding);
  const { confirmationConfig, transactionSummary, theme, surface } = opts;
  const adapters = createConfirmTxFlowAdapters(ctx);
  const session = createConfirmSession({
    adapters,
    worker,
    request,
    confirmationConfig,
    transactionSummary,
    theme,
    surface,
  });

  const signingSubject = getSignIntentDigestSubject(request);
  const subjectId =
    signingSubject.kind === 'near_wallet' ? signingSubject.nearAccountId : signingSubject.walletId;
  const nearAccountId = signingSubject.kind === 'near_wallet' ? signingSubject.nearAccountId : '';
  const intentPreparation = consumeIntentDigestPreparation(request.requestId);

  try {
    const signingAuthMode = getIntentDigestSigningAuthMode(request);
    let resolvedIntentDigest = String(getIntentDigest(request) || '').trim() || undefined;
    let resolvedChallengeB64u = String(request.payload.challengeB64u || '').trim();
    const requiresExplicitConfirmClick = confirmationConfig.kind === 'interactive';
    const rpId = adapters.security.getRpId();
    const securityContext: Partial<UserConfirmSecurityContext> | undefined = rpId
      ? { rpId }
      : undefined;

    if (requiresExplicitConfirmClick) {
      sendConfirmProgress(worker, {
        requestId: request.requestId,
        step: 2,
        phase: 'intent-confirmation-required',
        status: 'running',
        message: 'Awaiting confirmation click',
      });
    }

    let resolvePromptReady: (() => void) | undefined;
    const promptReady = new Promise<void>((resolve) => {
      resolvePromptReady = resolve;
    });
    const markPromptReady = () => {
      resolvePromptReady?.();
      resolvePromptReady = undefined;
    };
    const promptDecisionPromise = session.promptUser({
      securityContext,
      // Active Wallet Authority confirmation reviews the complete semantic
      // request already present in the display model. Non-semantic preparation
      // such as managed nonce reservation may finish after the click; signing
      // still waits for and authorizes the exact prepared digest below.
      loading: false,
      onMounted: () => {
        markPromptReady();
      },
    });
    void promptDecisionPromise.finally(markPromptReady);

    let decisionResolved = false;
    let intentPreparationApplied = false;
    const applyPreparedIntentToUi = (prepared: IntentDigestPreparationResult): void => {
      resolvedIntentDigest = String(prepared.intentDigest || '').trim() || resolvedIntentDigest;
      resolvedChallengeB64u = String(prepared.challengeB64u || '').trim() || resolvedChallengeB64u;
      session.updateUI({
        ...(prepared.displayModel ? { model: prepared.displayModel } : {}),
        ...(prepared.title ? { title: prepared.title } : {}),
        ...(prepared.body ? { body: prepared.body } : {}),
        loading: false,
      });
      intentPreparationApplied = true;
    };
    const preparedIntentPromise = intentPreparation
      ? (async () => {
          // Ensure UI is mounted before applying updates.
          await promptReady;
          return await intentPreparation;
        })()
      : undefined;
    if (preparedIntentPromise) {
      void preparedIntentPromise
        .then((prepared) => {
          if (decisionResolved || intentPreparationApplied) return;
          applyPreparedIntentToUi(prepared);
        })
        .catch((error: unknown) => {
          if (decisionResolved) return;
          session.updateUI({
            loading: false,
            errorMessage: String(toError(error)?.message || error || 'Failed to prepare intent'),
          });
        });
    }

    // Ordering matters: resolve user decision first so "Cancel" can close immediately
    // even while digest/challenge preparation is still running. Only confirmed flows
    // are allowed to wait for prepared intent data.
    const { confirmed, error: uiError, otpCode, emailOtpChallengeId } = await promptDecisionPromise;
    decisionResolved = true;
    if (!confirmed) {
      if (requiresExplicitConfirmClick) {
        sendConfirmationCancelledProgress(worker, request.requestId, uiError);
      }
      return session.confirmAndCloseModal({
        requestId: request.requestId,
        intentDigest: resolvedIntentDigest,
        confirmed: false,
        error: uiError,
      });
    }

    if (preparedIntentPromise) {
      const prepared = await preparedIntentPromise;
      if (!intentPreparationApplied) {
        applyPreparedIntentToUi(prepared);
      }
    }

    if (signingAuthMode === 'emailOtp') {
      if (requiresExplicitConfirmClick) {
        sendConfirmProgress(worker, {
          requestId: request.requestId,
          step: 2,
          phase: TOUCH_CONFIRM_PROGRESS_PHASE.CONFIRMATION_COMPLETE,
          status: 'succeeded',
          message: 'Email OTP submitted',
        });
      }
      return session.confirmAndCloseModal({
        requestId: request.requestId,
        intentDigest: resolvedIntentDigest,
        confirmed: true,
        otpCode: normalizeSixDigitOtpCode(otpCode),
        ...(emailOtpChallengeId ? { emailOtpChallengeId } : {}),
      });
    }

    if (signingAuthMode === 'warmSession') {
      if (requiresExplicitConfirmClick) {
        sendConfirmProgress(worker, {
          requestId: request.requestId,
          step: 2,
          phase: TOUCH_CONFIRM_PROGRESS_PHASE.CONFIRMATION_COMPLETE,
          status: 'succeeded',
          message: 'Confirmation complete',
        });
      }
      return session.confirmAndCloseModal({
        requestId: request.requestId,
        intentDigest: resolvedIntentDigest,
        confirmed: true,
      });
    }

    if (signingAuthMode === 'voiceId') {
      const challengeB64u = request.payload.webauthnChallenge?.challengeB64u;
      if (!challengeB64u) throw new Error('A VoiceID step-up requires the operation challenge');
      const voiceIdAssertion = await confirmVoiceIdStepUpInCard({
        ctx,
        session,
        plan: request.payload.signingAuthPlan,
        walletId: signingSubject.walletId,
        operationKind: signingSubject.kind === 'near_wallet' ? 'near.sign' : 'evm.sign',
        challengeB64u,
      });
      return session.confirmAndCloseModal({
        requestId: request.requestId,
        intentDigest: resolvedIntentDigest,
        confirmed: true,
        voiceIdAssertion,
      });
    }

    assertPasskeyCredentialLookupAllowed({
      stage: 'intent_digest_prompt',
      subjectId,
      requestId: request.requestId,
      signingAuthPlanKind: request.payload.signingAuthPlan.kind,
    });
    const challengeB64u = resolveTypedWebAuthnChallenge({
      webauthnChallenge: request.payload.webauthnChallenge,
      defaultChallengeB64u: String(resolvedChallengeB64u || '').trim(),
      requireTypedChallenge:
        request.payload.signingAuthPlan.kind === SigningAuthPlanKind.PasskeyReauth,
    });
    if (!challengeB64u) {
      throw new Error('Missing WebAuthn challenge digest for intent signing flow');
    }

    sendConfirmProgress(worker, {
      requestId: request.requestId,
      step: 3,
      phase: TOUCH_CONFIRM_PROGRESS_PHASE.PASSKEY_PROMPT_STARTED,
      status: 'running',
      message: 'Authenticating with passkey...',
    });

    const passkeyChallengeB64u = await walletWebAuthnChallengeB64u(challengeB64u);
    const serializedCredential =
      signingSubject.kind === 'near_wallet'
        ? await collectAuthenticationCredentialForChallengeB64u({
            credentialStore: ctx.webauthnCredentialStore,
            touchIdPrompt: ctx.touchIdPrompt,
            onBeforePrompt: reviewAdmission?.beforeCredential,
            cancellation: reviewAdmission
              ? { kind: 'abort_signal', signal: reviewAdmission.abortController.signal }
              : { kind: 'none' },
            nearAccountId,
            challengeB64u: passkeyChallengeB64u,
          })
        : await collectAuthenticationCredentialForWalletChallengeB64u({
            credentialStore: ctx.webauthnCredentialStore,
            touchIdPrompt: ctx.touchIdPrompt,
            onBeforePrompt: reviewAdmission?.beforeCredential,
            cancellation: reviewAdmission
              ? { kind: 'abort_signal', signal: reviewAdmission.abortController.signal }
              : { kind: 'none' },
            walletId: signingSubject.walletId,
            challengeB64u: passkeyChallengeB64u,
          });

    reviewAdmission?.afterCredential();
    sendConfirmProgress(worker, {
      requestId: request.requestId,
      step: 4,
      phase: TOUCH_CONFIRM_PROGRESS_PHASE.PASSKEY_PROMPT_SUCCEEDED,
      status: 'succeeded',
      message: 'Authentication complete',
    });

    return session.confirmAndCloseModal({
      requestId: request.requestId,
      intentDigest: resolvedIntentDigest,
      confirmed: true,
      credential: serializedCredential,
    });
  } catch (err: unknown) {
    clearIntentDigestPreparation(request.requestId);
    sendConfirmProgress(worker, {
      requestId: request.requestId,
      step: 4,
      phase: TOUCH_CONFIRM_PROGRESS_PHASE.PASSKEY_PROMPT_SUCCEEDED,
      status: 'failed',
      message: String(toError(err)?.message || err || ERROR_MESSAGES.collectCredentialsFailed),
    });
    const cancelled = isUserCancelledUserConfirm(err);
    const msg = String(toError(err)?.message || err || '');
    if (cancelled) {
      window.parent?.postMessage({ type: 'WALLET_UI_CLOSED' }, '*');
    }
    return session.confirmAndCloseModal({
      requestId: request.requestId,
      intentDigest: String(getIntentDigest(request) || '').trim() || undefined,
      confirmed: false,
      error: cancelled ? ERROR_MESSAGES.cancelled : msg || ERROR_MESSAGES.collectCredentialsFailed,
    });
  }
}

/**
 * The voice check of a VoiceID step-up, inside the operation's card: after a voice match the
 * enrolled device key signs the operation's challenge. The step-up needs no factor secret.
 */
async function confirmVoiceIdStepUpInCard(args: {
  ctx: UiConfirmContext;
  session: { updateUI: (props: ConfirmUIUpdate) => void };
  plan: { kind: string; walletAuthMethodId?: unknown };
  walletId: string;
  operationKind: 'near.sign' | 'evm.sign';
  challengeB64u: string;
}): Promise<VoiceIdOperationAssertion> {
  const confirm = args.ctx.voiceIdOperationConfirm;
  if (!confirm) throw new Error('VoiceID is unavailable in this Wallet host.');
  if (args.plan.kind !== SigningAuthPlanKind.VoiceIdReauth) {
    throw new Error('A VoiceID step-up requires a VoiceID plan');
  }
  const walletAuthMethodId = parseWalletAuthMethodId(args.plan.walletAuthMethodId);
  if (!walletAuthMethodId.ok) throw new Error('The VoiceID method of this step-up is invalid');
  const operationChallenge = parseDigestB64u(args.challengeB64u);
  const proof = await confirm({
    walletId: toWalletId(args.walletId),
    walletAuthMethodId: walletAuthMethodId.value,
    operationKind: args.operationKind,
    begin: async () => ({ operationChallenge, expiresAtMs: Date.now() + 60_000 }),
    mountCapture: (element) => {
      args.session.updateUI({ authMethodCapture: element });
      return (settlement) => {
        if (settlement !== 'succeeded') args.session.updateUI({ authMethodCapture: null });
      };
    },
  });
  proof.factorSecret32.fill(0);
  return proof.assertion;
}
