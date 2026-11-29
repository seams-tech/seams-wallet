import type { RegistrationResult, SeamsConfigsReadonly, WalletSession } from '@/core/types/seams';
import type { WalletSignerActivationSetV1 } from '@protocol/authorization/walletAuthority';
import type {
  RegistrationFlowEvent,
  RegistrationHooksOptions,
  UnlockFlowEvent,
} from '@/core/types/sdkSentEvents';
import {
  walletSessionRefFromSession,
  type ThresholdEcdsaChainTarget,
} from '@/core/signingEngine/interfaces/ecdsaChainTarget';
import { resolveConfiguredWalletSessionBudget } from '@/SeamsWeb/operations/auth/unlockSessionPolicy';
import type { WalletSessionBudget } from '@protocol/threshold/walletSessionBudget';
import {
  listConfiguredThresholdEcdsaPublicationTargets,
  listThresholdEcdsaProvisionTargets,
} from '@/SeamsWeb/operations/session/thresholdEcdsaProvisioning';
import {
  buildNearWalletRegistrationSignerSetSelection,
  registrationSelectionIncludesNear,
} from '@/SeamsWeb/operations/registration/registrationSignerSet';
import type {
  RequestEmailCodeInput,
  GoogleEmailOtpWalletAuthLoginFlow,
  EmailOtpEcdsaCapabilityArgs,
  EmailOtpEcdsaCapabilityResult,
  EmailOtpOperationChallengeResult,
  GoogleEmailOtpRegistrationCandidate,
  GoogleEmailOtpRegistrationOffer,
  GoogleEmailOtpWalletAuthEcdsaTargets,
  GoogleEmailOtpWalletAuthFailure,
  GoogleEmailOtpWalletAuthFailureCode,
  GoogleEmailOtpWalletAuthFlow,
  GoogleEmailOtpWalletAuthPromptCopy,
  GoogleEmailOtpWalletAuthRegistrationCompleted,
  GoogleEmailOtpWalletAuthRegistrationFlow,
  GoogleEmailOtpWalletAuthRequestedMode,
  GoogleEmailOtpWalletAuthResolvedMode,
  GoogleEmailOtpWalletAuthResult,
  GoogleEmailOtpWalletAuthStartInput,
  GoogleEmailOtpWalletAuthSubmitSuccess,
} from '@/SeamsWeb/publicApi/types';
import type { WalletRegistrationCommand } from '@/SeamsWeb/publicApi/createPublicApi';
import type {
  EmailOtpChallengeDelivery,
  GoogleEmailOtpProviderResolution,
} from '@/core/signingEngine/session/emailOtp/publicTypes';
import { type WalletId } from '@protocol/registration/registrationIntent';
import { walletIdFromString } from '@protocol/registration/registrationIds';
import { parseGoogleEmailOtpRegistrationOffer } from './registrationOffer';
import type { EmailOtpAuthoritySelector } from '@/core/signingEngine/workerManager/workerTypes';

const DEFAULT_FLOW_TTL_MS = 10 * 60 * 1000;

type GoogleEmailOtpWalletRegistrationArgs = WalletRegistrationCommand;

type EmailLoginOptions = Pick<
  GoogleEmailOtpWalletAuthStartInput,
  'relayUrl' | 'ecdsaTargets' | 'emailOtpAuthPolicy' | 'onEvent'
>;

type ActiveChallenge = {
  challengeId: string;
  expiresAtMs: number;
  emailHint: string;
  delivery: EmailOtpChallengeDelivery;
  walletAuthMethodId: string;
  signerSelection: EmailOtpOperationChallengeResult['signerSelection'];
};

type GoogleLoginEmailOtpEcdsaCapabilityArgs = EmailOtpEcdsaCapabilityArgs & {
  publicationChainTargets?: readonly ThresholdEcdsaChainTarget[];
};

type GoogleLoginEmailOtpEd25519YaoCapabilityArgs = {
  walletSession: ReturnType<typeof walletSessionRefFromSession>;
  authoritySelector: EmailOtpAuthoritySelector;
  /** Email OTP provider subject id, passed alongside the wallet-scoped session ref. */
  providerSubjectId: string;
  /** Verified email backing the auth-method hash for the Ed25519 unlock. */
  emailOtpAuthorityEmail: string;
  challengeId: string;
  otpCode: string;
  /** The app's Wallet Session budget. Null: the app asks for none. */
  walletSessionBudget: WalletSessionBudget | null;
  ed25519Selection: Extract<
    EmailOtpOperationChallengeResult['signerSelection'],
    { readonly kind: 'ed25519_only' }
  >;
};

type GoogleEmailOtpProviderResolutionRequest<
  TMode extends GoogleEmailOtpWalletAuthRequestedMode = GoogleEmailOtpWalletAuthRequestedMode,
> = {
  idToken: string;
  accountMode: TMode;
  relayUrl: string | undefined;
  /** Register-mode only: replace this subject's existing Email OTP wallet. */
  restartRegistrationOffer: boolean;
  loginWalletId?: string;
};

export type GoogleEmailOtpLinkedUnlockSelection =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'selected';
      readonly walletAuthMethodId: string;
      readonly execution: 'ordinary' | 'authority';
      /** Exact signer families on the selected authority; absent for legacy
          local factors that predate the V2 authority record. */
      readonly keyFamilies?: WalletSignerActivationSetV1['keyFamilies'];
    }
  | { readonly kind: 'rejected'; readonly message: string };

type GoogleSessionState = {
  walletId: WalletId;
  offer?: GoogleEmailOtpRegistrationOffer;
  providerSubject: string;
  emailHint: string;
  requestedMode: GoogleEmailOtpWalletAuthRequestedMode;
  mode: GoogleEmailOtpWalletAuthResolvedMode;
  registrationAttemptId?: string;
  expiresAtMs: number;
  linkedEmailOtpSelection?: Extract<GoogleEmailOtpLinkedUnlockSelection, { kind: 'selected' }>;
};

export type GoogleEmailOtpWalletAuthDeps = {
  configs: SeamsConfigsReadonly;
  resolveGoogleEmailOtpProvider(
    args: GoogleEmailOtpProviderResolutionRequest,
  ): Promise<GoogleEmailOtpProviderResolution>;
  requestEmailOtpChallenge(args: {
    walletId: string;
    walletAuthMethodId?: string;
    relayUrl?: string;
    onEvent?: (event: UnlockFlowEvent) => void;
  }): Promise<EmailOtpOperationChallengeResult>;
  prewarmEmailOtpYao(): Promise<void>;
  /** Whether this device holds an Email OTP factor for the wallet. */
  hasEmailOtpDeviceFactor(walletId: string): Promise<boolean>;
  registerWallet(args: GoogleEmailOtpWalletRegistrationArgs): Promise<RegistrationResult>;
  loginWithEmailOtpEcdsaCapability(
    args: GoogleLoginEmailOtpEcdsaCapabilityArgs,
  ): Promise<EmailOtpEcdsaCapabilityResult>;
  loginWithEmailOtpEd25519YaoCapability(
    args: GoogleLoginEmailOtpEd25519YaoCapabilityArgs,
  ): Promise<void>;
  /**
   * The subject that this device's email method of the wallet is bound to. A device with no record
   * of it answers `proven`, the subject that the caller proved.
   */
  resolveEmailProviderSubject(walletId: string, email: string, proven: string): Promise<string>;
  resolveLinkedEmailOtpWalletAuth?(args: {
    walletId: string;
    email: string;
    provider: 'google' | 'email';
    providerSubjectId: string;
  }): Promise<GoogleEmailOtpLinkedUnlockSelection>;
  loginWithLinkedEmailOtpWallet?(args: {
    walletId: string;
    walletAuthMethodId: string;
    email: string;
    providerSubjectId: string;
    provider?: 'google' | 'email';
    challengeId: string;
    otpCode: string;
    relayUrl: string;
  }): Promise<void>;
  getWalletSession(walletId: string): Promise<WalletSession>;
};

function ok<T>(value: T): GoogleEmailOtpWalletAuthResult<T> {
  return { ok: true, value };
}

function fail<T>(
  code: GoogleEmailOtpWalletAuthFailureCode,
  error: unknown,
): GoogleEmailOtpWalletAuthResult<T> {
  const message = error instanceof Error && error.message ? error.message : String(error || code);
  const retryAfterMs =
    error && typeof error === 'object' && 'retryAfterMs' in error
      ? Number(error.retryAfterMs)
      : NaN;
  const failure: GoogleEmailOtpWalletAuthFailure = {
    code,
    message,
    ...(Number.isFinite(retryAfterMs) && retryAfterMs >= 0
      ? { retryAfterMs: Math.floor(retryAfterMs) }
      : {}),
  };
  return { ok: false, error: failure };
}

function failWithMessage<T>(
  code: GoogleEmailOtpWalletAuthFailureCode,
  message: string,
  error: unknown,
): GoogleEmailOtpWalletAuthResult<T> {
  const base = fail<T>(code, error);
  if (base.ok) return base;
  return {
    ok: false,
    error: {
      ...base.error,
      message,
    },
  };
}

function classifyEmailOtpSubmitError(error: unknown): GoogleEmailOtpWalletAuthFailureCode {
  const code =
    error && typeof error === 'object' && 'code' in error ? String(error.code || '') : '';
  if (code.includes('rate')) return 'email_otp_rate_limited';
  if (code.includes('expired')) return 'email_otp_expired';
  if (code.includes('invalid') || code.includes('otp')) return 'email_otp_invalid_code';
  const message = error instanceof Error ? error.message.toLowerCase() : '';
  if (message.includes('backup')) return 'recovery_code_backup_incomplete';
  if (message.includes('expired')) return 'email_otp_expired';
  if (message.includes('invalid') || message.includes('code')) return 'email_otp_invalid_code';
  return 'unlock_failed';
}

function classifyRegistrationError(error: unknown): GoogleEmailOtpWalletAuthFailureCode {
  const code =
    error && typeof error === 'object' && 'code' in error ? String(error.code || '') : '';
  if (code === 'already_finalized_restore_required') return 'registration_restore_required';
  const message = error instanceof Error ? error.message.toLowerCase() : '';
  if (message.includes('already finalized') || message.includes('restore or unlock')) {
    return 'registration_restore_required';
  }
  if (message.includes('backup')) return 'recovery_code_backup_incomplete';
  if (message.includes('expired')) return 'flow_expired';
  return 'registration_failed';
}

function requireWalletId(resolution: GoogleEmailOtpProviderResolution): WalletId {
  const walletId = String(resolution.walletId || '').trim();
  if (!walletId) {
    throw new Error('Google verification did not return a wallet id');
  }
  return walletIdFromString(walletId);
}

function requireProviderSubject(resolution: GoogleEmailOtpProviderResolution): string {
  const providerSubject = String(resolution.providerSubject || '').trim();
  if (!providerSubject) {
    throw new Error('Google verification did not return a provider subject');
  }
  return providerSubject;
}

function requireEmail(resolution: GoogleEmailOtpProviderResolution): string {
  const email = String(resolution.email || '').trim();
  if (!email) {
    throw new Error('Google verification did not return an email address');
  }
  return email;
}

function parseOptionalExpiresAtMs(value?: number | string): number {
  const parsed =
    typeof value === 'number' ? value : typeof value === 'string' ? Date.parse(value) : NaN;
  return Number.isFinite(parsed) && parsed > Date.now() ? parsed : Date.now() + DEFAULT_FLOW_TTL_MS;
}

function requireRegistrationExpiresAtMs(value: unknown): number {
  const parsed =
    typeof value === 'number' ? value : typeof value === 'string' ? Date.parse(value) : NaN;
  if (!Number.isFinite(parsed) || parsed <= Date.now()) {
    throw new Error('Google Email OTP registration offer is expired or missing expiry');
  }
  return Math.floor(parsed);
}

function buildPrompt(input: {
  mode: GoogleEmailOtpWalletAuthResolvedMode;
  emailHint: string;
}): GoogleEmailOtpWalletAuthPromptCopy {
  if (input.mode === 'register') {
    return {
      title: 'Create your Email OTP wallet',
      description: `Google verified ${input.emailHint}.`,
      submitLabel: 'Create wallet',
      /* no helper: the field + "Generate another name" + button are self-evident */
      helperText: '',
    };
  }
  return {
    title: 'Check your email to unlock your wallet',
    description: `Enter the 6-digit code we sent to ${input.emailHint}.`,
    submitLabel: 'Unlock wallet',
    /* no helper: the description already explains the code */
    helperText: '',
  };
}

function resolveGoogleEmailOtpAuthMode(
  resolutionMode: GoogleEmailOtpProviderResolution['mode'],
): GoogleEmailOtpWalletAuthResolvedMode {
  return resolutionMode === 'register_started' ? 'register' : 'login';
}

function isMissingGoogleEmailOtpEnrollment(error: unknown): boolean {
  if (!error || typeof error !== 'object' || !('code' in error)) return false;
  const code = String(error.code || '').trim();
  const message =
    error instanceof Error
      ? error.message
      : String((error as { message?: unknown }).message || '').trim();
  return code === 'not_found' && /Email OTP enrollment not found/i.test(message);
}

function googleAccountRegistrationRequiredMessage(): string {
  return "Account doesn't exist. Create your account to continue.";
}

function classifyGoogleEmailOtpVerificationError(
  error: unknown,
): GoogleEmailOtpWalletAuthFailureCode {
  if (!error || typeof error !== 'object' || !('code' in error)) {
    return 'google_verification_failed';
  }
  const code = Reflect.get(error, 'code');
  return code === 'stale_identity_mapping'
    ? 'google_account_registration_required'
    : 'google_verification_failed';
}

function googleEmailOtpProviderResolutionRequest<
  TMode extends GoogleEmailOtpWalletAuthRequestedMode,
>(
  input: GoogleEmailOtpWalletAuthStartInput,
  accountMode: TMode,
): GoogleEmailOtpProviderResolutionRequest<TMode> {
  if (input.replaceExistingWallet === true && accountMode !== 'register') {
    throw new Error('replaceExistingWallet is only valid with register mode');
  }
  return {
    idToken: input.idToken,
    accountMode,
    relayUrl: input.relayUrl,
    restartRegistrationOffer: accountMode === 'register' && input.replaceExistingWallet === true,
    ...(input.mode === 'login' && input.loginTarget.kind === 'wallet'
      ? { loginWalletId: String(input.loginTarget.walletId) }
      : {}),
  };
}

function emailOtpProviderForResolvedSubject(input: {
  readonly providerSubject: string;
  readonly verifiedEmail: string;
}): 'google' | 'email' {
  return input.providerSubject.toLowerCase() === input.verifiedEmail.toLowerCase()
    ? 'email'
    : 'google';
}

async function resolveGoogleEmailOtpProviderForAuthFlow(args: {
  deps: GoogleEmailOtpWalletAuthDeps;
  input: GoogleEmailOtpWalletAuthStartInput;
}): Promise<GoogleEmailOtpProviderResolution> {
  return await args.deps.resolveGoogleEmailOtpProvider(
    googleEmailOtpProviderResolutionRequest(args.input, args.input.mode),
  );
}

function resolveSessionState(input: {
  authInput: GoogleEmailOtpWalletAuthStartInput;
  resolution: GoogleEmailOtpProviderResolution;
}): GoogleSessionState {
  const walletId =
    input.authInput.mode === 'login' && input.authInput.loginTarget.kind === 'wallet'
      ? walletIdFromString(String(input.authInput.loginTarget.walletId))
      : requireWalletId(input.resolution);
  const emailHint = requireEmail(input.resolution);
  const resolution = input.resolution;
  const mode = resolveGoogleEmailOtpAuthMode(resolution.mode);
  const offer =
    resolution.mode === 'register_started'
      ? parseGoogleEmailOtpRegistrationOffer({
          kind: 'google_email_otp_registration_offer_v1',
          offerId: resolution?.offer?.offerId,
          expiresAtMs: requireRegistrationExpiresAtMs(resolution.expiresAtMs),
          emailHint,
          candidates: resolution?.offer?.candidates,
          selectedCandidateId: resolution?.offer?.selectedCandidateId,
        })
      : undefined;
  const resolvedWalletId = offer
    ? selectedGoogleEmailOtpRegistrationCandidate(offer).walletId
    : walletId;
  return {
    walletId: resolvedWalletId,
    ...(offer ? { offer } : {}),
    providerSubject: requireProviderSubject(input.resolution),
    emailHint,
    requestedMode: input.authInput.mode,
    mode,
    expiresAtMs:
      resolution.mode === 'register_started'
        ? requireRegistrationExpiresAtMs(resolution.expiresAtMs)
        : parseOptionalExpiresAtMs(undefined),
    ...(resolution.mode === 'register_started'
      ? { registrationAttemptId: resolution.registrationAttemptId }
      : {}),
  };
}

async function selectLinkedEmailOtpWalletAuth(args: {
  deps: GoogleEmailOtpWalletAuthDeps;
  state: GoogleSessionState;
}): Promise<GoogleSessionState> {
  if (args.state.mode !== 'login' || !args.deps.resolveLinkedEmailOtpWalletAuth) {
    return args.state;
  }
  const walletId = String(args.state.walletId);
  const providerSubject = await args.deps.resolveEmailProviderSubject(
    walletId,
    args.state.emailHint,
    args.state.providerSubject,
  );
  const state = { ...args.state, providerSubject };
  const selection = await args.deps.resolveLinkedEmailOtpWalletAuth({
    walletId,
    email: state.emailHint,
    provider: emailOtpProviderForResolvedSubject({
      providerSubject,
      verifiedEmail: state.emailHint,
    }),
    providerSubjectId: providerSubject,
  });
  switch (selection.kind) {
    case 'none':
      return state;
    case 'selected':
      return { ...state, linkedEmailOtpSelection: selection };
    case 'rejected':
      throw new Error(selection.message);
    default:
      selection satisfies never;
      throw new Error('Google Email OTP linked auth selection is invalid');
  }
}

function rotateOfferCandidate(args: {
  offer: GoogleEmailOtpRegistrationOffer;
  currentWalletId: WalletId;
}): GoogleEmailOtpRegistrationCandidate | null {
  const currentIndex = args.offer.candidates.findIndex(
    (candidate) => candidate.walletId === args.currentWalletId,
  );
  if (currentIndex < 0 || args.offer.candidates.length < 2) return null;
  return args.offer.candidates[(currentIndex + 1) % args.offer.candidates.length] || null;
}

function selectedGoogleEmailOtpRegistrationCandidate(
  offer: GoogleEmailOtpRegistrationOffer,
): GoogleEmailOtpRegistrationCandidate {
  const candidate = offer.candidates.find(
    (entry) => entry.candidateId === offer.selectedCandidateId,
  );
  if (!candidate) {
    throw new Error('Google Email OTP registration offer selected candidate is missing');
  }
  return candidate;
}

/**
 * An email code opens a wallet only on a device that holds the wallet's Email OTP factor. Without
 * one, the flow sends no code and asks for device linking or the recovery code.
 */
async function deviceFactorMissing<T>(
  deps: GoogleEmailOtpWalletAuthDeps,
  state: Pick<GoogleSessionState, 'walletId' | 'emailHint'>,
): Promise<GoogleEmailOtpWalletAuthResult<T> | null> {
  if (await deps.hasEmailOtpDeviceFactor(String(state.walletId))) return null;
  return {
    ok: false,
    error: {
      code: 'email_otp_device_factor_missing',
      message:
        'This device has no Email OTP key for this wallet. Link it from a device that has the wallet, or use a recovery code.',
      account: { walletId: state.walletId, emailHint: state.emailHint },
    },
  };
}

async function requestLoginChallenge(args: {
  deps: GoogleEmailOtpWalletAuthDeps;
  state: GoogleSessionState;
  relayUrl?: string;
  onEvent?: (event: RegistrationFlowEvent | UnlockFlowEvent) => void;
}): Promise<ActiveChallenge> {
  const result = await args.deps.requestEmailOtpChallenge({
    walletId: args.state.walletId,
    ...(args.state.linkedEmailOtpSelection
      ? { walletAuthMethodId: args.state.linkedEmailOtpSelection.walletAuthMethodId }
      : {}),
    ...(args.relayUrl ? { relayUrl: args.relayUrl } : {}),
    ...(args.onEvent ? { onEvent: args.onEvent } : {}),
  });
  return {
    challengeId: result.challengeId,
    expiresAtMs: requireLoginChallengeExpiry(result.expiresAtMs),
    emailHint: result.delivery.emailHint,
    delivery: result.delivery,
    walletAuthMethodId: result.walletAuthMethodId,
    signerSelection: result.signerSelection,
  };
}

function requireLoginChallengeExpiry(value: unknown): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value <= Date.now()) {
    throw new Error('Email code challenge is expired or missing expiry');
  }
  return value;
}

function resolveRegistrationEcdsaTargets(args: {
  configs: SeamsConfigsReadonly;
  policy?: GoogleEmailOtpWalletAuthEcdsaTargets;
}): readonly ThresholdEcdsaChainTarget[] {
  const policy = args.policy || { kind: 'configured' as const };
  if (policy.kind === 'none') return [];
  if (policy.kind === 'explicit') return policy.targets;
  return listThresholdEcdsaProvisionTargets({
    signerOptions: args.configs.signing.thresholdEcdsa.provisioningDefaults,
    chains: args.configs.network.chains,
  }).map((target) => target.chainTarget);
}

function resolveLoginEcdsaTargets(args: {
  configs: SeamsConfigsReadonly;
  policy?: GoogleEmailOtpWalletAuthEcdsaTargets;
}): readonly ThresholdEcdsaChainTarget[] {
  const policy = args.policy || { kind: 'configured' as const };
  if (policy.kind === 'none') return [];
  if (policy.kind === 'explicit') return policy.targets;
  return listConfiguredThresholdEcdsaPublicationTargets(args.configs.network.chains).map(
    (target) => target.chainTarget,
  );
}

function registrationOptionsFromInput(args: {
  onEvent?: GoogleEmailOtpWalletAuthStartInput['onEvent'];
  recoveryCodeBackup?: GoogleEmailOtpWalletAuthStartInput['recoveryCodeBackup'];
}): RegistrationHooksOptions {
  return {
    ...(args.onEvent ? { onEvent: args.onEvent } : {}),
    ...(args.recoveryCodeBackup ? { recoveryCodeBackup: args.recoveryCodeBackup } : {}),
  };
}

async function loginWithConfiguredTargets(args: {
  deps: GoogleEmailOtpWalletAuthDeps;
  state: GoogleSessionState;
  input: EmailLoginOptions;
  challenge: ActiveChallenge;
  otpCode: string;
  targets: readonly ThresholdEcdsaChainTarget[];
}): Promise<void> {
  // The session ref stays wallet-scoped; the Google provider subject travels in
  // its own field on both the Ed25519 and the ECDSA call.
  const walletSession = walletSessionRefFromSession({ walletId: args.state.walletId });
  const authoritySelector: EmailOtpAuthoritySelector = {
    kind: 'wallet_auth_method',
    walletAuthMethodId: args.challenge.walletAuthMethodId,
  };
  const [primaryTarget] = args.targets;
  if (!primaryTarget) {
    if (args.challenge.signerSelection.kind !== 'ed25519_only') {
      throw new Error('Selected Email OTP authority requires an ECDSA chain target');
    }
    await args.deps.loginWithEmailOtpEd25519YaoCapability({
      walletSession,
      authoritySelector,
      providerSubjectId: args.state.providerSubject,
      emailOtpAuthorityEmail: args.state.emailHint,
      challengeId: args.challenge.challengeId,
      otpCode: args.otpCode,
      walletSessionBudget: resolveConfiguredWalletSessionBudget(args.deps.configs),
      ed25519Selection: args.challenge.signerSelection,
    });
    return;
  }
  const common = {
    walletSession,
    walletAuthMethodId: authoritySelector.walletAuthMethodId,
    providerIdentity: {
      provider: emailOtpProviderForResolvedSubject({
        providerSubject: args.state.providerSubject,
        verifiedEmail: args.state.emailHint,
      }),
      providerSubjectId: args.state.providerSubject,
    },
    challengeId: args.challenge.challengeId,
    emailOtpAuthorityEmail: args.state.emailHint,
    otpCode: args.otpCode,
    ...(args.input.relayUrl ? { relayUrl: args.input.relayUrl } : {}),
    ...(args.input.emailOtpAuthPolicy ? { emailOtpAuthPolicy: args.input.emailOtpAuthPolicy } : {}),
    ...(args.input.onEvent ? { onEvent: args.input.onEvent } : {}),
  };
  if (args.challenge.signerSelection.kind !== 'ecdsa') {
    throw new Error('Selected Email OTP authority has no ECDSA signer');
  }
  await args.deps.loginWithEmailOtpEcdsaCapability({
    ...common,
    chainTarget: primaryTarget,
    publicationChainTargets: args.targets,
    keyHandle: args.challenge.signerSelection.keyHandle,
    ed25519Selection: args.challenge.signerSelection.ed25519,
  });
}

function registrationOptionsForNoEcdsa(args: {
  options: RegistrationHooksOptions;
}): RegistrationHooksOptions {
  return {
    ...args.options,
    signerOptions: {
      tempo: { enabled: false },
      evm: { enabled: false },
    },
  };
}

async function assertLoggedIn(
  deps: GoogleEmailOtpWalletAuthDeps,
  walletId: WalletId,
): Promise<WalletSession> {
  const session = await deps.getWalletSession(walletId);
  if (
    session.appIdentity.kind !== 'resolved' ||
    String(session.appIdentity.walletId) !== String(walletId) ||
    session.authentication.kind !== 'authenticated' ||
    String(session.authentication.walletId) !== String(walletId)
  ) {
    throw new Error('Wallet auth completed, but the local signing session is not ready yet.');
  }
  return session;
}

async function assertRegistrationPersisted(
  deps: GoogleEmailOtpWalletAuthDeps,
  walletId: WalletId,
): Promise<WalletSession> {
  const session = await deps.getWalletSession(walletId);
  if (
    session.appIdentity.kind !== 'resolved' ||
    String(session.appIdentity.walletId) !== String(walletId)
  ) {
    throw new Error('Wallet registration completed, but the local wallet identity is not ready.');
  }
  return session;
}

type GoogleEmailOtpRegistrationPrewarm =
  | { kind: 'not_started' }
  | { kind: 'started'; completion: Promise<void> };

function startGoogleEmailOtpRegistrationPrewarm(
  deps: GoogleEmailOtpWalletAuthDeps,
  signerSelection: GoogleEmailOtpWalletRegistrationArgs['signerSelection'],
): GoogleEmailOtpRegistrationPrewarm {
  if (!registrationSelectionIncludesNear(signerSelection)) return { kind: 'not_started' };
  const completion = deps.prewarmEmailOtpYao().catch(() => undefined);
  return { kind: 'started', completion };
}

export async function startGoogleSignIn(
  deps: GoogleEmailOtpWalletAuthDeps,
  input: GoogleEmailOtpWalletAuthStartInput,
): Promise<GoogleEmailOtpWalletAuthResult<GoogleEmailOtpWalletAuthFlow>> {
  let sessionState: GoogleSessionState;
  try {
    const resolution = await resolveGoogleEmailOtpProviderForAuthFlow({
      deps,
      input,
    });
    sessionState = resolveSessionState({
      authInput: input,
      resolution,
    });
    sessionState = await selectLinkedEmailOtpWalletAuth({ deps, state: sessionState });
  } catch (error: unknown) {
    return fail(classifyGoogleEmailOtpVerificationError(error), error);
  }

  if (sessionState.mode === 'register') {
    return ok(
      createGoogleEmailOtpWalletRegistrationFlow(deps, {
        state: sessionState,
        input,
        prewarm: { kind: 'not_started' },
      }),
    );
  }

  try {
    const missing = await deviceFactorMissing<GoogleEmailOtpWalletAuthFlow>(deps, sessionState);
    if (missing) return missing;
    const challenge = await requestLoginChallenge({
      deps,
      state: sessionState,
      ...(input.relayUrl ? { relayUrl: input.relayUrl } : {}),
      ...(input.onEvent ? { onEvent: input.onEvent } : {}),
    });
    return ok(createGoogleEmailOtpWalletLoginFlow(deps, { state: sessionState, challenge, input }));
  } catch (error: unknown) {
    if (isMissingGoogleEmailOtpEnrollment(error)) {
      return failWithMessage(
        'google_account_registration_required',
        googleAccountRegistrationRequiredMessage(),
        error,
      );
    }
    return fail('email_otp_challenge_failed', error);
  }
}

export async function requestEmailCode(
  deps: GoogleEmailOtpWalletAuthDeps,
  input: RequestEmailCodeInput,
): Promise<GoogleEmailOtpWalletAuthResult<GoogleEmailOtpWalletAuthLoginFlow>> {
  if (input.method === 'google') {
    const result = await startGoogleSignIn(deps, {
      mode: 'login',
      idToken: input.idToken,
      loginTarget: input.target,
      onEvent: input.onEvent,
    });
    if (!result.ok) return result;
    if (result.value.mode !== 'login') {
      return fail('unlock_failed', new Error('Email unlock requires an existing wallet'));
    }
    return ok(result.value);
  }
  const started = await startEmailUnlock(deps, input);
  return started.ok ? ok(started.value.flow) : started;
}

/** Asks for the code that unlocks the wallet with the email method of this address. */
export async function startEmailUnlock(
  deps: GoogleEmailOtpWalletAuthDeps,
  input: Extract<RequestEmailCodeInput, { method: 'email' }>,
): Promise<
  GoogleEmailOtpWalletAuthResult<{
    readonly challengeId: string;
    readonly flow: GoogleEmailOtpWalletAuthLoginFlow;
  }>
> {
  try {
    const email = input.email.trim().toLowerCase();
    if (!email) throw new Error('Email address is required');
    const state = await selectLinkedEmailOtpWalletAuth({
      deps,
      state: {
        walletId: walletIdFromString(input.walletId),
        providerSubject: email,
        emailHint: email,
        requestedMode: 'login',
        mode: 'login',
        expiresAtMs: Date.now() + DEFAULT_FLOW_TTL_MS,
      },
    });
    if (!state.linkedEmailOtpSelection) {
      return fail('unlock_failed', new Error('No active email method matches this wallet'));
    }
    const missing = await deviceFactorMissing<never>(deps, state);
    if (missing) return missing;
    const challenge = await requestLoginChallenge({ deps, state, onEvent: input.onEvent });
    const flow = createGoogleEmailOtpWalletLoginFlow(deps, {
      state,
      challenge,
      input: { onEvent: input.onEvent },
    });
    return ok({ challengeId: challenge.challengeId, flow });
  } catch (error: unknown) {
    return fail('email_otp_challenge_failed', error);
  }
}

function createFlowLiveness(args: { state: GoogleSessionState }): {
  ensureActive(): void;
  burn(): void;
} {
  let active = true;
  return {
    ensureActive() {
      if (!active) throw new Error('Google Email OTP wallet auth flow is no longer active');
      if (Date.now() > args.state.expiresAtMs) {
        active = false;
        throw new Error('Google Email OTP wallet auth flow expired');
      }
    },
    burn() {
      active = false;
    },
  };
}

function relayerUrlFromInput(args: {
  deps: GoogleEmailOtpWalletAuthDeps;
  input: EmailLoginOptions;
}): string {
  return String(args.input.relayUrl || args.deps.configs.network.relayer?.url || '').trim();
}

function createGoogleEmailOtpWalletRegistrationFlow(
  deps: GoogleEmailOtpWalletAuthDeps,
  args: {
    state: GoogleSessionState;
    input: GoogleEmailOtpWalletAuthStartInput;
    prewarm: GoogleEmailOtpRegistrationPrewarm;
  },
): GoogleEmailOtpWalletAuthRegistrationFlow {
  const registrationAttemptId = String(args.state.registrationAttemptId || '').trim();
  if (!registrationAttemptId) {
    throw new Error('Google Email OTP registration requires a registration attempt id');
  }
  if (!args.state.offer) {
    throw new Error('Google Email OTP registration requires an offer');
  }
  const offer = args.state.offer;
  const requiredTargets = resolveRegistrationEcdsaTargets({
    configs: deps.configs,
    policy: args.input.ecdsaTargets,
  });
  const hookOptions = registrationOptionsFromInput({
    onEvent: args.input.onEvent,
    recoveryCodeBackup: args.input.recoveryCodeBackup,
  });
  const registrationOptions = requiredTargets.length
    ? hookOptions
    : registrationOptionsForNoEcdsa({ options: hookOptions });
  const selectedWalletId = selectedGoogleEmailOtpRegistrationCandidate(offer).walletId;
  const registrationAuthMethod = {
    kind: 'email_otp',
    proofKind: 'google_sso_registration',
    email: args.state.emailHint,
    providerSubject: args.state.providerSubject,
    googleEmailOtpRegistrationAttemptId: registrationAttemptId,
    googleEmailOtpRegistrationOfferId: offer.offerId,
    googleEmailOtpRegistrationCandidateId: offer.selectedCandidateId,
  } satisfies GoogleEmailOtpWalletRegistrationArgs['authMethod'];
  const registrationArgs: GoogleEmailOtpWalletRegistrationArgs = {
    completion: 'wallet_session',
    wallet: { kind: 'provided', walletId: selectedWalletId },
    authMethod: registrationAuthMethod,
    /* An explicit selection registers exactly that set; without one the flow
       builds it from configuration, which is what an application wants. The
       explicit form is how a wallet comes to own one signer family rather than
       whatever the environment configures. */
    signerSelection:
      args.input.signerSelection ??
      buildNearWalletRegistrationSignerSetSelection({
        configs: deps.configs,
        options: registrationOptions,
        ecdsaChainTargets: requiredTargets,
      }),
    options: registrationOptions,
  };
  const prewarm =
    args.prewarm.kind === 'not_started'
      ? startGoogleEmailOtpRegistrationPrewarm(deps, registrationArgs.signerSelection)
      : args.prewarm;
  const liveness = createFlowLiveness({ state: args.state });
  const flowId = `google-email-otp-registration:${selectedWalletId}:${registrationAttemptId}`;
  return {
    kind: 'google_email_otp_wallet_auth_flow_v1',
    state: 'registration_ready',
    flowId,
    requestedMode: args.state.requestedMode,
    mode: 'register',
    walletId: selectedWalletId,
    emailHint: args.state.emailHint,
    prompt: buildPrompt({ mode: 'register', emailHint: args.state.emailHint }),
    expiresAtMs: args.state.expiresAtMs,
    completeRegistration: async (): Promise<
      GoogleEmailOtpWalletAuthResult<GoogleEmailOtpWalletAuthRegistrationCompleted>
    > => {
      try {
        liveness.ensureActive();
        const result = await deps.registerWallet(registrationArgs);
        if (!result.success) {
          const error = Object.assign(new Error(result.error || 'Wallet registration failed'), {
            code: result.errorCode,
          });
          return fail(classifyRegistrationError(error), error);
        }
        liveness.burn();
        const session = await assertRegistrationPersisted(deps, selectedWalletId);
        return ok({ walletId: selectedWalletId, mode: 'register', session, registration: result });
      } catch (error: unknown) {
        return fail(classifyRegistrationError(error), error);
      }
    },
    rerollWalletId: async (): Promise<
      GoogleEmailOtpWalletAuthResult<GoogleEmailOtpWalletAuthRegistrationFlow>
    > => {
      try {
        liveness.ensureActive();
        if (!args.state.offer) {
          return fail(
            'google_verification_failed',
            new Error('Google Email OTP registration offer is missing wallet candidates'),
          );
        }
        const nextCandidate = rotateOfferCandidate({
          offer: args.state.offer,
          currentWalletId: selectedWalletId,
        });
        if (!nextCandidate) {
          return fail(
            'google_verification_failed',
            new Error('Google Email OTP registration offer has no alternate wallet candidate'),
          );
        }
        liveness.burn();
        return ok(
          createGoogleEmailOtpWalletRegistrationFlow(deps, {
            state: {
              ...args.state,
              walletId: nextCandidate.walletId,
              offer: {
                ...args.state.offer,
                selectedCandidateId: nextCandidate.candidateId,
              },
            },
            input: args.input,
            prewarm,
          }),
        );
      } catch (error: unknown) {
        return fail('google_verification_failed', error);
      }
    },
    cancel: async (): Promise<void> => {
      liveness.burn();
    },
  };
}

class EmailUnlockLiveness {
  private state: 'ready' | 'running' | 'finished' = 'ready';

  constructor(private readonly expiresAtMs: number) {}

  begin(): void {
    if (this.state !== 'ready') throw new Error('Email unlock flow is no longer available');
    if (Date.now() >= this.expiresAtMs) {
      this.state = 'finished';
      throw new Error('Email unlock flow expired');
    }
    this.state = 'running';
  }

  release(): void {
    if (this.state === 'running') this.state = 'ready';
  }

  burn(): void {
    this.state = 'finished';
  }

  cancel(): void {
    if (this.state === 'running') throw new Error('Email unlock operation is already in progress');
    this.burn();
  }
}

function createGoogleEmailOtpWalletLoginFlow(
  deps: GoogleEmailOtpWalletAuthDeps,
  args: {
    state: GoogleSessionState;
    challenge: ActiveChallenge;
    input: EmailLoginOptions;
  },
): GoogleEmailOtpWalletAuthLoginFlow {
  const liveness = new EmailUnlockLiveness(args.state.expiresAtMs);
  const flowId = `google-email-otp-login:${args.state.walletId}:${args.challenge.challengeId}`;
  return {
    kind: 'google_email_otp_wallet_auth_flow_v1',
    state: 'challenge_sent',
    flowId,
    requestedMode: args.state.requestedMode,
    mode: 'login',
    walletId: args.state.walletId,
    emailHint: args.challenge.emailHint,
    prompt: buildPrompt({ mode: 'login', emailHint: args.challenge.emailHint }),
    delivery: args.challenge.delivery,
    expiresAtMs: args.state.expiresAtMs,
    resend: async (): Promise<GoogleEmailOtpWalletAuthResult<GoogleEmailOtpWalletAuthFlow>> => {
      let ownsOperation = false;
      try {
        liveness.begin();
        ownsOperation = true;
        const challenge = await requestLoginChallenge({
          deps,
          state: args.state,
          ...(args.input.relayUrl ? { relayUrl: args.input.relayUrl } : {}),
          ...(args.input.onEvent ? { onEvent: args.input.onEvent } : {}),
        });
        liveness.burn();
        return ok(
          createGoogleEmailOtpWalletLoginFlow(deps, {
            state: args.state,
            challenge,
            input: args.input,
          }),
        );
      } catch (error: unknown) {
        return fail('email_otp_challenge_failed', error);
      } finally {
        if (ownsOperation) liveness.release();
      }
    },
    submit: async (submitInput: {
      otpCode: string;
    }): Promise<GoogleEmailOtpWalletAuthResult<GoogleEmailOtpWalletAuthSubmitSuccess>> => {
      let ownsOperation = false;
      try {
        liveness.begin();
        ownsOperation = true;
        if (Date.now() >= args.challenge.expiresAtMs) {
          return fail('email_otp_expired', new Error('Email code expired. Request a new code.'));
        }
        const otpCode = String(submitInput.otpCode || '').trim();
        if (!/^\d{6}$/.test(otpCode)) {
          return fail(
            'email_otp_invalid_code',
            new Error('Enter the 6-digit code from your email.'),
          );
        }
        const configuredTargets = resolveLoginEcdsaTargets({
          configs: deps.configs,
          policy: args.input.ecdsaTargets,
        });
        /* Configured chain targets describe the app, not the wallet. An
           authority without the ECDSA family must unlock through the Ed25519
           path even when the app configures ECDSA chains. */
        const requiredTargets =
          args.challenge.signerSelection.kind === 'ed25519_only' ? [] : configuredTargets;
        if (args.state.linkedEmailOtpSelection?.execution === 'authority') {
          if (!deps.loginWithLinkedEmailOtpWallet) {
            throw new Error('Exact linked Email OTP wallet unlock is unavailable');
          }
          await deps.loginWithLinkedEmailOtpWallet({
            walletId: String(args.state.walletId),
            walletAuthMethodId: args.state.linkedEmailOtpSelection.walletAuthMethodId,
            email: args.state.emailHint,
            providerSubjectId: args.state.providerSubject,
            challengeId: args.challenge.challengeId,
            otpCode,
            relayUrl: relayerUrlFromInput({ deps, input: args.input }),
          });
        } else {
          await loginWithConfiguredTargets({
            deps,
            state: args.state,
            input: args.input,
            challenge: args.challenge,
            otpCode,
            targets: requiredTargets,
          });
        }
        liveness.burn();
        const session = await assertLoggedIn(deps, args.state.walletId);
        return ok({ walletId: args.state.walletId, mode: 'login', session });
      } catch (error: unknown) {
        return fail(classifyEmailOtpSubmitError(error), error);
      } finally {
        if (ownsOperation) liveness.release();
      }
    },
    cancel: async (): Promise<void> => {
      liveness.cancel();
    },
  };
}
