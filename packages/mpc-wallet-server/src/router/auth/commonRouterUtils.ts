import type {
  D1EcdsaAdmissionPolicyRead,
  D1Ed25519AdmissionPolicyRead,
} from '../cloudflare/d1/signingAdmission/d1RouterAbNormalSigningAdmissionStore';
import type { EcdsaMaterialRead } from '../../core/d1EcdsaSignerRead';
import type { Ed25519SignerRead } from '../../core/d1Ed25519SignerRead';
import type { ThresholdRuntimePolicyScope } from '../../core/types';
import type { RouterApiAuthorizationSessionService } from '../framework/authServicePort';
import type {
  RouterApiEd25519WalletSessionSigningRead,
  RouterApiWalletSessionAuthorizationV2AdmissionContext,
  RouterApiWalletSessionExactOperationContext,
  RouterApiWalletSessionSigningCandidate,
  RouterApiWalletSessionAuthorizationV2ExhaustedCandidateContext,
} from '../framework/authServicePort';
import type {
  RouterApiProjectEnvironmentResolver,
  RouterApiPublishableKeyAuthAdapter,
} from '../framework/routerApi';
import { extractBearerCredential } from '@shared/utils/requestHeaders';
import { keyRefusalCode, readPublishableKeyRequest } from '../../../../host/src/credentials/keyChecks';
import {
  normalizeRuntimePolicyScope,
  normalizeRuntimePolicyScopeFields,
} from '@protocol/threshold/signingRootScope';
import {
  walletSessionFailure,
  walletSessionFailureMessage,
  type WalletSessionFailureCode,
} from './walletSessionFailure';
import {
  resolveWalletSessionAuthorizationV2AdministrationAdmission,
  resolveWalletSessionAuthorizationV2Admission,
  type WalletSessionAuthorizationV2AdministrationAdmissionResult,
  type WalletSessionAuthorizationV2AdministrationOperation,
  type WalletSessionAuthorizationV2AdmissionResult,
  type WalletSessionAuthorizationV2RequestedOperation,
} from '../domains/signingOperations/walletExecutionAdmission';

type AuthorizeErr = {
  ok: false;
  code: 'sessions_disabled' | WalletSessionFailureCode;
  message: string;
};

export type WalletSessionOperationCredentialAdmission =
  | {
      readonly kind: 'wallet_session_operation_credential_v1';
      readonly curve: 'ed25519';
      readonly context: RouterApiWalletSessionAuthorizationV2AdmissionContext;
      readonly admission: Extract<
        WalletSessionAuthorizationV2AdmissionResult,
        { readonly ok: true; readonly keyFamily: 'ed25519' }
      >;
    }
  | {
      readonly kind: 'wallet_session_operation_credential_v1';
      readonly curve: 'ecdsa';
      readonly context: RouterApiWalletSessionAuthorizationV2AdmissionContext;
      readonly admission: Extract<
        WalletSessionAuthorizationV2AdmissionResult,
        { readonly ok: true; readonly keyFamily: 'ecdsa_secp256k1' }
      >;
    };

type WalletSessionOperationCredentialResolution =
  | { readonly kind: 'not_found' }
  | { readonly kind: 'rejected' }
  | { readonly kind: 'admitted'; readonly admission: WalletSessionOperationCredentialAdmission };

type WalletSessionOperationCredentialRequest =
  | Pick<
      Extract<WalletSessionAuthorizationV2RequestedOperation, { readonly keyFamily: 'ed25519' }>,
      'keyFamily' | 'operationKind'
    >
  | Pick<
      Extract<
        WalletSessionAuthorizationV2RequestedOperation,
        { readonly keyFamily: 'ecdsa_secp256k1' }
      >,
      'keyFamily' | 'operationKind'
    >;

export function resolveWalletSessionOperationCredentialAdmissionFromContext(input: {
  readonly context: RouterApiWalletSessionAuthorizationV2AdmissionContext;
  readonly nowMs: number;
  readonly operation: WalletSessionOperationCredentialRequest;
}): Exclude<WalletSessionOperationCredentialResolution, { readonly kind: 'not_found' }> {
  const context = input.context;
  const identity = {
    tenantId: context.authorization.session.tenantId,
    principalId: context.authorization.session.principalId,
    walletId: context.authorization.session.walletId,
  };
  const operation: WalletSessionAuthorizationV2RequestedOperation =
    input.operation.keyFamily === 'ed25519'
      ? { ...identity, keyFamily: 'ed25519', operationKind: input.operation.operationKind }
      : {
          ...identity,
          keyFamily: 'ecdsa_secp256k1',
          operationKind: input.operation.operationKind,
        };
  const admission = resolveWalletSessionAuthorizationV2Admission({
    authorization: context.authorization.session,
    authority: context.authority,
    authMethod: context.authMethod,
    operation,
    retiredAtMs: context.retiredAtMs,
    nowMs: input.nowMs,
  });
  if (!admission.ok || admission.keyFamily !== input.operation.keyFamily) {
    // The response stays "scope mismatch"; the log names the refused check.
    console.warn('[wallet-session] operation credential refused', {
      keyFamily: input.operation.keyFamily,
      operationKind: input.operation.operationKind,
      error: admission.ok ? 'key_family_mismatch' : admission.error,
    });
    return { kind: 'rejected' };
  }
  if (admission.keyFamily === 'ed25519') {
    return {
      kind: 'admitted',
      admission: {
        kind: 'wallet_session_operation_credential_v1',
        curve: 'ed25519',
        context,
        admission,
      },
    };
  }
  return {
    kind: 'admitted',
    admission: {
      kind: 'wallet_session_operation_credential_v1',
      curve: 'ecdsa',
      context,
      admission,
    },
  };
}

export async function resolveWalletSessionOperationCredentialAdmission(input: {
  readonly authorizationSessions: RouterApiAuthorizationSessionService;
  readonly token: string;
  readonly nowMs: number;
  readonly operation: WalletSessionOperationCredentialRequest;
}): Promise<WalletSessionOperationCredentialResolution> {
  const context =
    await input.authorizationSessions.readWalletSessionAuthorizationV2ByOperationCredential({
      tenantId: input.authorizationSessions.tenantId,
      token: input.token,
      nowMs: input.nowMs,
    });
  if (!context) return { kind: 'not_found' };
  return resolveWalletSessionOperationCredentialAdmissionFromContext({
    context,
    nowMs: input.nowMs,
    operation: input.operation,
  });
}

type WalletSessionAdministrationRequest = Pick<
  WalletSessionAuthorizationV2AdministrationOperation,
  'kind' | 'walletId'
>;

export type WalletSessionAdministrationAdmission = {
  readonly kind: 'wallet_session_administration_v1';
  readonly operationKind: 'link_devices';
  readonly context: RouterApiWalletSessionAuthorizationV2AdmissionContext;
  readonly admission: Extract<
    WalletSessionAuthorizationV2AdministrationAdmissionResult,
    { readonly ok: true }
  >;
};

type WalletSessionAdministrationResolution =
  | { readonly kind: 'not_found' }
  | { readonly kind: 'rejected' }
  | { readonly kind: 'admitted'; readonly admission: WalletSessionAdministrationAdmission };

export async function resolveWalletSessionAdministrationAdmission(input: {
  readonly authorizationSessions: RouterApiAuthorizationSessionService;
  readonly token: string;
  readonly nowMs: number;
  readonly operation: WalletSessionAdministrationRequest;
}): Promise<WalletSessionAdministrationResolution> {
  const context =
    await input.authorizationSessions.readWalletSessionAuthorizationV2ByOperationCredential({
      tenantId: input.authorizationSessions.tenantId,
      token: input.token,
      nowMs: input.nowMs,
    });
  if (!context) return { kind: 'not_found' };
  const session = context.authorization.session;
  const admission = resolveWalletSessionAuthorizationV2AdministrationAdmission({
    authorization: session,
    authority: context.authority,
    authMethod: context.authMethod,
    operation: {
      kind: input.operation.kind,
      tenantId: session.tenantId,
      principalId: session.principalId,
      walletId: input.operation.walletId,
    },
    retiredAtMs: context.retiredAtMs,
    nowMs: input.nowMs,
  });
  if (!admission.ok) return { kind: 'rejected' };
  return {
    kind: 'admitted',
    admission: {
      kind: 'wallet_session_administration_v1',
      operationKind: admission.operationKind,
      context,
      admission,
    },
  };
}

export type ThresholdEd25519SessionInputs =
  | {
      readonly ok: true;
      readonly kind: 'wallet_session_operation_credential_v1';
      readonly admission: Extract<
        WalletSessionOperationCredentialAdmission,
        { readonly curve: 'ed25519' }
      >;
      readonly context: RouterApiWalletSessionAuthorizationV2AdmissionContext;
      /** The session wallet's signer and policy rows, read in the session's statement. */
      readonly signerRead: Ed25519SignerRead;
      readonly policyRead: D1Ed25519AdmissionPolicyRead;
    }
  | AuthorizeErr;

export async function validateRouterAbEd25519WalletSessionInputs(input: {
  headers: Record<string, string | string[] | undefined>;
  authorizationSessions: RouterApiAuthorizationSessionService | null | undefined;
  nowMs?: () => number;
  operationKind: Extract<
    WalletSessionAuthorizationV2RequestedOperation,
    { readonly keyFamily: 'ed25519' }
  >['operationKind'];
  /** The material the request names; the session must admit exactly this activation. */
  materialActivation: import('@protocol/router-ab/routerAbNormalSigningIdentity').RouterAbMpcMaterialActivationRefWire;
}): Promise<ThresholdEd25519SessionInputs> {
  const authorizationSessions = input.authorizationSessions;
  if (!authorizationSessions) {
    return {
      ok: false,
      code: 'sessions_disabled',
      message: 'Sessions are not configured on this server',
    };
  }

  const token = extractBearerCredential(input.headers);
  if (!token) return walletSessionFailure('wallet_session_missing');
  const nowMs = input.nowMs || Date.now;
  let read: RouterApiEd25519WalletSessionSigningRead | null;
  let resolution: ReturnType<typeof resolveWalletSessionOperationCredentialAdmissionFromContext>;
  try {
    read = await authorizationSessions.readEd25519WalletSessionSigningReadByOperationCredential({
      tenantId: authorizationSessions.tenantId,
      token,
      nowMs: nowMs(),
      materialActivation: input.materialActivation,
    });
    if (!read) {
      return {
        ok: false,
        code: 'wallet_session_invalid',
        message: walletSessionFailureMessage('wallet_session_invalid'),
      };
    }
    resolution = resolveWalletSessionOperationCredentialAdmissionFromContext({
      context: read.context,
      nowMs: nowMs(),
      operation: { keyFamily: 'ed25519', operationKind: input.operationKind },
    });
  } catch {
    return walletSessionFailure('wallet_session_unavailable');
  }
  if (resolution.kind === 'rejected' || resolution.admission.curve !== 'ed25519') {
    return walletSessionFailure('wallet_session_scope_mismatch');
  }
  return {
    ok: true,
    kind: 'wallet_session_operation_credential_v1',
    admission: resolution.admission,
    context: resolution.admission.context,
    signerRead: read.signerRead,
    policyRead: read.policyRead,
  };
}

export type ThresholdEcdsaSessionInputs =
  | {
      readonly ok: true;
      readonly materialRead: EcdsaMaterialRead;
      readonly policyRead: D1EcdsaAdmissionPolicyRead;
      readonly kind: 'wallet_session_operation_credential_v1';
      readonly admission: Extract<
        WalletSessionOperationCredentialAdmission,
        { readonly curve: 'ecdsa' }
      >;
      readonly context: RouterApiWalletSessionAuthorizationV2AdmissionContext;
      readonly candidate?: never;
    }
  | {
      readonly ok: true;
      readonly materialRead: EcdsaMaterialRead;
      readonly policyRead: D1EcdsaAdmissionPolicyRead;
      readonly kind: 'wallet_session_operation_credential_exhausted_candidate_v1';
      readonly candidate: RouterApiWalletSessionAuthorizationV2ExhaustedCandidateContext;
      readonly admission?: never;
      readonly context?: never;
    }
  | AuthorizeErr;

export async function validateEcdsaPreprocessingSession(input: {
  readonly headers: Record<string, string | string[] | undefined>;
  readonly authorizationSessions: RouterApiAuthorizationSessionService | null | undefined;
}): Promise<
  | AuthorizeErr
  | {
      readonly ok: true;
      readonly kind: 'ecdsa_preprocessing_session';
      readonly session: RouterApiWalletSessionExactOperationContext['session'];
      readonly ownerWalletScope: RouterApiWalletSessionExactOperationContext['ownerWalletScope'];
      readonly signer: Extract<
        WalletSessionAuthorizationV2AdmissionResult,
        { readonly ok: true; readonly keyFamily: 'ecdsa_secp256k1' }
      >['signer'];
      readonly materialActivation: Extract<
        WalletSessionAuthorizationV2AdmissionResult,
        { readonly ok: true; readonly keyFamily: 'ecdsa_secp256k1' }
      >['materialActivation'];
    }
> {
  const service = input.authorizationSessions;
  if (!service)
    return { ok: false, code: 'sessions_disabled', message: 'Sessions are not configured' };
  const token = extractBearerCredential(input.headers);
  if (!token) return walletSessionFailure('wallet_session_missing');
  try {
    // This reader validates live identity without requiring a signing allowance.
    const context = await service.readWalletSessionExactOperationContextByCredential({
      tenantId: service.tenantId,
      token,
      nowMs: Date.now(),
    });
    if (!context) return walletSessionFailure('wallet_session_invalid');
    const session = context.session;
    const admission = resolveWalletSessionAuthorizationV2Admission({
      authorization: session,
      authority: context.authority,
      authMethod: context.authMethod,
      retiredAtMs: context.retiredAtMs,
      nowMs: Date.now(),
      operation: {
        tenantId: service.tenantId,
        principalId: session.principalId,
        walletId: session.walletId,
        keyFamily: 'ecdsa_secp256k1',
        operationKind: 'evm.sign_transaction',
      },
    });
    if (!admission.ok || admission.keyFamily !== 'ecdsa_secp256k1') {
      return walletSessionFailure('wallet_session_scope_mismatch');
    }
    return {
      ok: true,
      kind: 'ecdsa_preprocessing_session',
      session,
      ownerWalletScope: context.ownerWalletScope,
      signer: admission.signer,
      materialActivation: admission.materialActivation,
    };
  } catch {
    return walletSessionFailure('wallet_session_unavailable');
  }
}

export async function validateRouterAbEcdsaDerivationWalletSessionInputs(input: {
  materialActivation: import('@protocol/router-ab/routerAbNormalSigningIdentity').RouterAbMpcMaterialActivationRefWire;
  headers: Record<string, string | string[] | undefined>;
  authorizationSessions: RouterApiAuthorizationSessionService | null | undefined;
  nowMs?: () => number;
  operationKind: Extract<
    WalletSessionAuthorizationV2RequestedOperation,
    { readonly keyFamily: 'ecdsa_secp256k1' }
  >['operationKind'];
}): Promise<ThresholdEcdsaSessionInputs> {
  const authorizationSessions = input.authorizationSessions;
  if (!authorizationSessions) {
    return {
      ok: false,
      code: 'sessions_disabled',
      message: 'Sessions are not configured on this server',
    };
  }

  const token = extractBearerCredential(input.headers);
  if (!token) return walletSessionFailure('wallet_session_missing');
  const nowMs = input.nowMs || Date.now;
  let candidate: RouterApiWalletSessionSigningCandidate | null;
  try {
    candidate = await authorizationSessions.readWalletSessionSigningCandidateByOperationCredential({
      tenantId: authorizationSessions.tenantId,
      token,
      nowMs: nowMs(),
      materialActivation: input.materialActivation,
    });
  } catch {
    return walletSessionFailure('wallet_session_unavailable');
  }
  if (!candidate) {
    return {
      ok: false,
      code: 'wallet_session_invalid',
      message: walletSessionFailureMessage('wallet_session_invalid'),
    };
  }
  if (candidate.kind === 'exhausted') {
    return {
      ok: true,
      kind: 'wallet_session_operation_credential_exhausted_candidate_v1',
      candidate: candidate.candidate,
      materialRead: candidate.materialRead,
      policyRead: candidate.policyRead,
    };
  }
  const resolution = resolveWalletSessionOperationCredentialAdmissionFromContext({
    context: candidate.context,
    nowMs: nowMs(),
    operation: { keyFamily: 'ecdsa_secp256k1', operationKind: input.operationKind },
  });
  if (resolution.kind === 'rejected') {
    return walletSessionFailure('wallet_session_scope_mismatch');
  }
  if (resolution.admission.curve !== 'ecdsa') {
    return walletSessionFailure('wallet_session_scope_mismatch');
  }
  return {
    ok: true,
    kind: 'wallet_session_operation_credential_v1',
    admission: resolution.admission,
    context: resolution.admission.context,
    materialRead: candidate.materialRead,
    policyRead: candidate.policyRead,
  };
}

type ThresholdRuntimePolicyScopeResolution =
  | { ok: true; scope?: ThresholdRuntimePolicyScope }
  | {
      ok: false;
      status: 401 | 403 | 500;
      code: 'route_auth_not_configured' | 'unauthorized' | 'forbidden';
      message: string;
    };

export async function resolveThresholdRuntimePolicyScope(input: {
  explicitScopeRaw: unknown;
  projectEnvironmentIdRaw?: unknown;
  headers: Headers | Record<string, string | string[] | undefined>;
  origin?: string | null;
  publishableKeyAuth?: RouterApiPublishableKeyAuthAdapter | null;
  orgProjectEnv?: RouterApiProjectEnvironmentResolver | null;
}): Promise<ThresholdRuntimePolicyScopeResolution> {
  if (
    input.explicitScopeRaw !== null &&
    typeof input.explicitScopeRaw === 'object' &&
    !Array.isArray(input.explicitScopeRaw)
  ) {
    try {
      const scope = await resolveActiveRuntimePolicyScopeFromFields({
        orgProjectEnv: input.orgProjectEnv || null,
        fields: normalizeRuntimePolicyScopeFields(input.explicitScopeRaw),
      });
      return {
        ok: true,
        scope,
      };
    } catch {
      return { ok: true };
    }
  }

  // The publishable key is the trigger and the source of truth: its own row
  // carries the environment it belongs to, and the scope below is built purely
  // from the authenticated principal. `projectEnvironmentId` is therefore
  // optional — when a client does send one it is forwarded as a cross-check, so
  // a staging key aimed at a production environment id still fails closed.
  const projectEnvironmentId = String(input.projectEnvironmentIdRaw || '').trim();
  const keyRequest = readPublishableKeyRequest({
    headers: input.headers,
    origin: input.origin,
    environmentId: projectEnvironmentId,
    environment: 'cross_check',
  });
  if (!keyRequest.ok && keyRequest.code === 'publishable_key_missing') {
    // No managed credential presented: this is not a managed deployment.
    if (!projectEnvironmentId) return { ok: true };
    return {
      ok: false,
      status: 401,
      code: 'unauthorized',
      message: 'Managed runtime scope bootstrap requires a publishable key',
    };
  }

  const publishableKeyAuth = input.publishableKeyAuth || null;
  if (!publishableKeyAuth) {
    return {
      ok: false,
      status: 500,
      code: 'route_auth_not_configured',
      message: 'Runtime scope bootstrap requires publishable key auth on this server',
    };
  }

  if (!keyRequest.ok) {
    return {
      ok: false,
      status: 403,
      code: 'forbidden',
      message: 'Managed runtime scope bootstrap requires an Origin header',
    };
  }

  const authResult = await publishableKeyAuth.authenticate(keyRequest.request);
  if (!authResult.ok) {
    return {
      ok: false,
      status: authResult.status,
      code: keyRefusalCode(authResult.status),
      message: authResult.message,
    };
  }

  const projectEnvironment = await resolveRuntimeProjectEnvironment({
    orgProjectEnv: input.orgProjectEnv || null,
    orgId: authResult.principal.orgId,
    environmentId: authResult.principal.environmentId,
  });
  if (!projectEnvironment) return { ok: true };

  return {
    ok: true,
    scope: {
      orgId: authResult.principal.orgId,
      projectId: projectEnvironment.projectId,
      envId: projectEnvironment.envId,
      signingRootVersion: projectEnvironment.signingRootVersion,
    },
  };
}

async function resolveActiveRuntimePolicyScopeFromFields(input: {
  orgProjectEnv: RouterApiProjectEnvironmentResolver | null;
  fields: Omit<ThresholdRuntimePolicyScope, 'signingRootVersion'> & {
    readonly signingRootVersion?: string;
  };
}): Promise<ThresholdRuntimePolicyScope> {
  const resolved = await resolveActiveRuntimePolicyScopeForEnvironment({
    orgProjectEnv: input.orgProjectEnv,
    orgId: input.fields.orgId,
    projectId: input.fields.projectId,
    envId: input.fields.envId,
    fallbackSigningRootVersion: input.fields.signingRootVersion,
  });
  if (resolved) return resolved;
  return normalizeRuntimePolicyScope(input.fields);
}

export async function resolveActiveRuntimePolicyScopeForEnvironment(input: {
  orgProjectEnv: RouterApiProjectEnvironmentResolver | null;
  orgId: string;
  environmentId?: string;
  projectId?: string;
  envId?: string;
  fallbackSigningRootVersion?: string;
}): Promise<ThresholdRuntimePolicyScope | undefined> {
  const orgId = String(input.orgId || '').trim();
  if (!orgId) return undefined;
  const activeEnvironment = await resolveRuntimeProjectEnvironment({
    orgProjectEnv: input.orgProjectEnv,
    orgId,
    environmentId: input.environmentId,
    projectId: input.projectId,
    envId: input.envId,
  });
  if (activeEnvironment) {
    return {
      orgId,
      projectId: activeEnvironment.projectId,
      envId: activeEnvironment.envId,
      signingRootVersion: activeEnvironment.signingRootVersion,
    };
  }
  const projectId = String(input.projectId || '').trim();
  const envId = String(input.envId || '').trim();
  const signingRootVersion = String(input.fallbackSigningRootVersion || '').trim();
  if (projectId && envId && signingRootVersion) {
    return { orgId, projectId, envId, signingRootVersion };
  }
  return undefined;
}

async function resolveRuntimeProjectEnvironment(input: {
  orgProjectEnv: RouterApiProjectEnvironmentResolver | null;
  orgId: string;
  environmentId?: string;
  projectId?: string;
  envId?: string;
}): Promise<{ projectId: string; envId: string; signingRootVersion: string } | undefined> {
  if (!input.orgProjectEnv) return undefined;
  try {
    const environmentId = String(input.environmentId || '').trim();
    const projectIdFilter = String(input.projectId || '').trim();
    const envIdFilter = String(input.envId || '').trim();
    const environments = await input.orgProjectEnv.listEnvironments({
      orgId: input.orgId,
      actorUserId: 'runtime-scope-bootstrap',
      roles: ['system'],
      ...(environmentId ? { environmentId } : {}),
      ...(projectIdFilter ? { projectId: projectIdFilter } : {}),
    });
    const environment = environments.find((entry) => {
      if (environmentId && entry.id !== environmentId) return false;
      if (projectIdFilter && entry.projectId !== projectIdFilter) return false;
      if (envIdFilter && entry.key !== envIdFilter) return false;
      return true;
    });
    const projectId = String(environment?.projectId || '').trim();
    const envId = String(environment?.key || '').trim();
    const signingRootVersion = String(environment?.signingRootVersion || '').trim();
    return projectId && envId && signingRootVersion
      ? { projectId, envId, signingRootVersion }
      : undefined;
  } catch {
    return undefined;
  }
}
