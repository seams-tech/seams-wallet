import {
  publishWalletLifecycleHome,
  type WalletLifecycleRoutingPublisher,
} from '../../../../authorization/lifecycleRouting';
import {
  parseRouterAbEd25519YaoRecoveryActivationExecuteRequestV1,
  parseRouterAbEd25519YaoRecoveryActivationRequestV1,
  parseRouterAbEd25519YaoRecoveryAdmissionRequestV1,
  parseRouterAbEd25519YaoRecoveryStatusRequestV1,
  parseRouterAbEd25519YaoWarmRecoveryBootstrapRequestV1,
  ROUTER_AB_ED25519_YAO_RECOVERY_ACTIVATE_PATH_V1,
  ROUTER_AB_ED25519_YAO_RECOVERY_ADMISSION_PATH_V1,
  ROUTER_AB_ED25519_YAO_RECOVERY_EXECUTE_PATH_V1,
  ROUTER_AB_ED25519_YAO_RECOVERY_STATUS_PATH_V1,
  ROUTER_AB_ED25519_YAO_WARM_RECOVERY_BOOTSTRAP_PATH_V1,
  type RouterAbEd25519YaoActivationAdmissionReceiptV1,
  type RouterAbEd25519YaoActivationExecuteRequestV1,
  type RouterAbEd25519YaoActivationResultV1,
  type RouterAbEd25519YaoRecoveryActivationReceiptV1,
  type RouterAbEd25519YaoRecoveryActivationRequestV1,
  type RouterAbEd25519YaoRecoveryAdmissionRequestV1,
  type RouterAbEd25519YaoRecoveryStatusRequestV1,
  type RouterAbEd25519YaoRecoveryStatusV1,
  type RouterAbEd25519YaoWarmRecoveryBootstrapRequestV1,
} from '@protocol/router-ab/routerAbEd25519Yao';
import {
  createRouterAbTraceContextV1,
  parseRouterAbTraceContextV1,
  ROUTER_AB_TRACE_ID_HEADER_V1,
  type RouterAbTraceContextV1,
} from '@protocol/router-ab/routerAbTraceContext';
import { json, readJson } from '../../../framework/http';
import {
  InMemoryRouterAbEd25519YaoRecoveryService,
  buildWarmRecoveryBootstrapResponse,
  recoveryAuthorizationBinding,
  type RouterAbEd25519YaoCapabilityPersistenceV1,
  type RouterAbEd25519YaoRecoveryActivationClaimV1,
  type RouterAbEd25519YaoRecoveryAdmissionClaimV1,
  type RouterAbEd25519YaoRecoveryAuthorizationAdapter,
  type RouterAbEd25519YaoRecoveryAuthorizationResult,
  type RouterAbEd25519YaoRecoveryBackend,
  type RouterAbEd25519YaoRecoveryBackendResult,
  type RouterAbEd25519YaoRecoveryExecuteClaimV1,
  type RouterAbEd25519YaoRecoveryFailure,
  type RouterAbEd25519YaoRecoveryServiceResult,
  type RouterAbEd25519YaoActiveCapabilityRehydratorV1,
  type RouterAbEd25519YaoActiveCapabilityResolverV1,
  type WarmBootstrapLinkedEd25519AuthorityReaderV1,
} from './routerAbEd25519YaoRecovery';
export type { WarmBootstrapLinkedEd25519AuthorityReaderV1 } from './routerAbEd25519YaoRecovery';
import {
  runRouterAbEd25519YaoRegistrationTwoPhaseV1,
  type RouterAbEd25519YaoRegistrationTwoPhaseBackendResultV1,
  type RouterAbEd25519YaoRegistrationTwoPhaseCompletionV1,
  type RouterAbEd25519YaoRegistrationTwoPhasePrepareResultV1,
  type RouterAbEd25519YaoRegistrationTwoPhaseRunResultV1,
} from '../registration/routerAbEd25519YaoRegistrationTwoPhaseRunner';
import type {
  RouterAbEd25519YaoProductRegistrationPartitionedStateCommitResultV1,
  RouterAbEd25519YaoProductRegistrationPartitionedStateStoreV1,
} from '../capabilityLifecycle/routerAbEd25519YaoProductRegistrationPartitionedStateStore';
import type { RouterAbEd25519YaoProductRegistrationStateV1 } from '../capabilityLifecycle/routerAbEd25519YaoProductRegistration';

type RecoveryAdmissionReceipt = RouterAbEd25519YaoActivationAdmissionReceiptV1<'recovery'>;
type RecoveryExecuteRequest = RouterAbEd25519YaoActivationExecuteRequestV1<'recovery'>;
type RecoveryExecutionResult = RouterAbEd25519YaoActivationResultV1<'recovery'>;

type AuthorizationFailure = Extract<
  RouterAbEd25519YaoRecoveryAuthorizationResult,
  { readonly ok: false }
>;

type RecoveryRequest =
  | {
      readonly kind: 'warm_bootstrap';
      readonly value: RouterAbEd25519YaoWarmRecoveryBootstrapRequestV1;
    }
  | {
      readonly kind: 'admit';
      readonly value: RouterAbEd25519YaoRecoveryAdmissionRequestV1;
    }
  | {
      readonly kind: 'execute';
      readonly value: RecoveryExecuteRequest;
    }
  | {
      readonly kind: 'activate';
      readonly value: RouterAbEd25519YaoRecoveryActivationRequestV1;
    }
  | {
      readonly kind: 'status';
      readonly value: RouterAbEd25519YaoRecoveryStatusRequestV1;
    };

type RecoveryResponse =
  | RouterAbEd25519YaoRecoveryServiceResult<RecoveryAdmissionReceipt>
  | RouterAbEd25519YaoRecoveryServiceResult<RecoveryExecutionResult>
  | RouterAbEd25519YaoRecoveryServiceResult<RouterAbEd25519YaoRecoveryActivationReceiptV1>
  | AuthorizationFailure;

type TraceResolution =
  | { readonly ok: true; readonly value: RouterAbTraceContextV1 }
  | { readonly ok: false; readonly message: string };

type RouterAbEd25519YaoRecoveryRequestScopedCloudflareInputV1 = {
  readonly lifecycleRouting?: WalletLifecycleRoutingPublisher;
  readonly request: Request;
  readonly store: RouterAbEd25519YaoProductRegistrationPartitionedStateStoreV1;
  readonly backend: RouterAbEd25519YaoRecoveryBackend;
  readonly authorization: RouterAbEd25519YaoRecoveryAuthorizationAdapter;
  readonly capabilityPersistence: RouterAbEd25519YaoCapabilityPersistenceV1;
  readonly capabilities: RouterAbEd25519YaoActiveCapabilityResolverV1 &
    RouterAbEd25519YaoActiveCapabilityRehydratorV1;
  readonly linkedAuthorities?: WarmBootstrapLinkedEd25519AuthorityReaderV1 | null;
};

type RecoveryRequestScopedContext = {
  readonly input: RouterAbEd25519YaoRecoveryRequestScopedCloudflareInputV1;
  readonly trace: RouterAbTraceContextV1;
};

class RecoveryAdmissionRequestRun {
  constructor(
    private readonly context: RecoveryRequestScopedContext,
    private readonly request: RouterAbEd25519YaoRecoveryAdmissionRequestV1,
  ) {}

  async prepare(
    state: RouterAbEd25519YaoProductRegistrationStateV1,
  ): Promise<
    RouterAbEd25519YaoRegistrationTwoPhasePrepareResultV1<
      RouterAbEd25519YaoRecoveryAdmissionClaimV1,
      RecoveryResponse,
      AuthorizationFailure | RouterAbEd25519YaoRecoveryFailure
    >
  > {
    const authorized = await this.context.input.authorization.authorize({
      kind: 'admit',
      request: this.context.input.request,
      body: this.request,
    });
    if (!authorized.ok) return { kind: 'rejected', value: authorized };
    const service = this.service(state);
    const prepared = service.prepareAdmitRecovery(
      this.request,
      recoveryAuthorizationBinding(authorized),
      await this.context.input.backend.resolveRecoveryDispatchRoot(this.request),
      Date.now(),
    );
    if (prepared.kind !== 'failed') {
      const published = await publishWalletLifecycleHome(
        this.context.input.lifecycleRouting ?? null,
        'yao_recovery',
        this.request,
      );
      if (!published.ok) return { kind: 'rejected', value: published };
    }
    switch (prepared.kind) {
      case 'claimed':
        return { kind: 'claimed', state, claim: prepared.claim };
      case 'completed':
        return {
          kind: 'completed',
          value: { ok: true, status: 200, value: prepared.value },
        };
      case 'failed':
        return { kind: 'rejected', value: prepared.failure };
    }
  }

  async backend(
    _claim: RouterAbEd25519YaoRecoveryAdmissionClaimV1,
  ): Promise<
    RouterAbEd25519YaoRegistrationTwoPhaseBackendResultV1<RouterAbEd25519YaoRecoveryBackendResult>
  > {
    try {
      return {
        kind: 'response',
        value: await this.context.input.backend.admitRecovery(this.request, this.context.trace),
      };
    } catch (error: unknown) {
      return {
        kind: 'uncertain',
        message: error instanceof Error ? error.message : String(error),
      };
    }
  }

  async complete(
    state: RouterAbEd25519YaoProductRegistrationStateV1,
    claim: RouterAbEd25519YaoRecoveryAdmissionClaimV1,
    backend: RouterAbEd25519YaoRecoveryBackendResult,
  ): Promise<RouterAbEd25519YaoRegistrationTwoPhaseCompletionV1<RecoveryResponse>> {
    const value = this.service(state).commitAdmitRecovery({
      request: this.request,
      claim,
      outcome: { kind: 'backend_response', result: backend },
    });
    return { kind: 'state', state, value };
  }

  private service(
    state: RouterAbEd25519YaoProductRegistrationStateV1,
  ): InMemoryRouterAbEd25519YaoRecoveryService {
    return new InMemoryRouterAbEd25519YaoRecoveryService(
      this.context.input.backend,
      state.recovery,
    );
  }
}

class RecoveryExecutionRequestRun {
  constructor(
    private readonly context: RecoveryRequestScopedContext,
    private readonly request: RecoveryExecuteRequest,
  ) {}

  async prepare(
    state: RouterAbEd25519YaoProductRegistrationStateV1,
  ): Promise<
    RouterAbEd25519YaoRegistrationTwoPhasePrepareResultV1<
      RouterAbEd25519YaoRecoveryExecuteClaimV1,
      RecoveryResponse,
      AuthorizationFailure | RouterAbEd25519YaoRecoveryFailure
    >
  > {
    const service = this.service(state);
    const ownership = service.recoveryOwnershipGeneration(this.request.binding);
    if (!ownership.ok) return { kind: 'rejected', value: ownership };
    const authorized = await this.context.input.authorization.authorize({
      kind: 'execute',
      ownershipGeneration: ownership.value,
      request: this.context.input.request,
      body: this.request,
    });
    if (!authorized.ok) return { kind: 'rejected', value: authorized };
    const prepared = service.prepareExecuteRecovery(
      this.request,
      recoveryAuthorizationBinding(authorized),
      Date.now(),
    );
    switch (prepared.kind) {
      case 'claimed':
        return { kind: 'claimed', state, claim: prepared.claim };
      case 'completed':
        return {
          kind: 'completed',
          value: { ok: true, status: 200, value: prepared.value },
        };
      case 'failed':
        return { kind: 'rejected', value: prepared.failure };
    }
  }

  async backend(
    claim: RouterAbEd25519YaoRecoveryExecuteClaimV1,
  ): Promise<
    RouterAbEd25519YaoRegistrationTwoPhaseBackendResultV1<RouterAbEd25519YaoRecoveryBackendResult>
  > {
    try {
      return {
        kind: 'response',
        value: await this.context.input.backend.executeRecovery(
          this.request,
          claim,
          this.context.trace,
        ),
      };
    } catch (error: unknown) {
      return {
        kind: 'uncertain',
        message: error instanceof Error ? error.message : String(error),
      };
    }
  }

  async complete(
    state: RouterAbEd25519YaoProductRegistrationStateV1,
    claim: RouterAbEd25519YaoRecoveryExecuteClaimV1,
    backend: RouterAbEd25519YaoRecoveryBackendResult,
  ): Promise<RouterAbEd25519YaoRegistrationTwoPhaseCompletionV1<RecoveryResponse>> {
    const value = this.service(state).commitExecuteRecovery({
      request: this.request,
      claim,
      outcome: { kind: 'backend_response', result: backend },
    });
    return { kind: 'state', state, value };
  }

  private service(
    state: RouterAbEd25519YaoProductRegistrationStateV1,
  ): InMemoryRouterAbEd25519YaoRecoveryService {
    return new InMemoryRouterAbEd25519YaoRecoveryService(
      this.context.input.backend,
      state.recovery,
    );
  }
}

class RecoveryActivationRequestRun {
  constructor(
    private readonly context: RecoveryRequestScopedContext,
    private readonly request: RouterAbEd25519YaoRecoveryActivationRequestV1,
  ) {}

  async prepare(
    state: RouterAbEd25519YaoProductRegistrationStateV1,
  ): Promise<
    RouterAbEd25519YaoRegistrationTwoPhasePrepareResultV1<
      RouterAbEd25519YaoRecoveryActivationClaimV1,
      RecoveryResponse,
      AuthorizationFailure | RouterAbEd25519YaoRecoveryFailure
    >
  > {
    const service = this.service(state);
    const ownership = service.recoveryOwnershipGeneration(this.request.binding);
    if (!ownership.ok) return { kind: 'rejected', value: ownership };
    const authorized = await this.context.input.authorization.authorize({
      kind: 'activate',
      ownershipGeneration: ownership.value,
      request: this.context.input.request,
      body: this.request,
    });
    if (!authorized.ok) return { kind: 'rejected', value: authorized };
    const prepared = service.prepareActivateRecovery(
      this.request,
      recoveryAuthorizationBinding(authorized),
    );
    switch (prepared.kind) {
      case 'claimed':
        return { kind: 'claimed', state, claim: prepared.claim };
      case 'completed':
        return {
          kind: 'completed',
          value: { ok: true, status: 200, value: prepared.value },
        };
      case 'failed':
        return { kind: 'rejected', value: prepared.failure };
    }
  }

  async backend(
    claim: RouterAbEd25519YaoRecoveryActivationClaimV1,
  ): Promise<
    RouterAbEd25519YaoRegistrationTwoPhaseBackendResultV1<RouterAbEd25519YaoRecoveryBackendResult>
  > {
    try {
      return {
        kind: 'response',
        value: await this.context.input.backend.activateRecovery(
          this.request,
          claim.dispatchRoot,
          claim.ownershipGeneration,
          this.context.trace,
        ),
      };
    } catch (error: unknown) {
      return {
        kind: 'uncertain',
        message: error instanceof Error ? error.message : String(error),
      };
    }
  }

  async complete(
    state: RouterAbEd25519YaoProductRegistrationStateV1,
    claim: RouterAbEd25519YaoRecoveryActivationClaimV1,
    backend: RouterAbEd25519YaoRecoveryBackendResult,
  ): Promise<RouterAbEd25519YaoRegistrationTwoPhaseCompletionV1<RecoveryResponse>> {
    const committed = await this.service(state).commitActivateRecovery({
      request: this.request,
      claim,
      outcome: { kind: 'backend_response', result: backend },
    });
    switch (committed.kind) {
      case 'uncertain':
        return { kind: 'state', state, value: committed.failure };
      case 'completed':
        return { kind: 'state', state, value: committed.value };
      case 'promoted':
        // The capability replacement commits with the promoted state, or neither does.
        return { kind: 'state_with_write', state, value: committed.value, write: committed.write };
    }
  }

  private service(
    state: RouterAbEd25519YaoProductRegistrationStateV1,
  ): InMemoryRouterAbEd25519YaoRecoveryService {
    return new InMemoryRouterAbEd25519YaoRecoveryService(
      this.context.input.backend,
      state.recovery,
      this.context.input.capabilityPersistence,
    );
  }
}

export async function handleRouterAbEd25519YaoRecoveryRequestScopedCloudflareV1(
  input: RouterAbEd25519YaoRecoveryRequestScopedCloudflareInputV1,
): Promise<Response> {
  if (input.request.method !== 'POST') {
    return json(
      { ok: false, code: 'method_not_allowed', message: 'Method not allowed' },
      { status: 405 },
    );
  }
  const trace = resolveTrace(input.request);
  if (!trace.ok) {
    return json({ ok: false, code: 'invalid_trace_id', message: trace.message }, { status: 400 });
  }
  const parsed = await parseRecoveryRequest(input.request);
  if ('response' in parsed) return parsed.response;
  const context: RecoveryRequestScopedContext = { input, trace: trace.value };
  try {
    if (parsed.kind === 'warm_bootstrap') {
      return await runWarmRecoveryBootstrapRequest(context, parsed.value);
    }
    if (parsed.kind === 'status') {
      return await runRecoveryStatusRequest(context, parsed.value);
    }
    const result = await runRecoveryRequest(context, parsed);
    return recoveryResponse(result);
  } catch (error: unknown) {
    return json(
      {
        ok: false,
        code: 'router_state_unavailable',
        message: error instanceof Error ? error.message : String(error),
      },
      { status: 503 },
    );
  }
}

async function runRecoveryStatusRequest(
  context: RecoveryRequestScopedContext,
  request: RouterAbEd25519YaoRecoveryStatusRequestV1,
): Promise<Response> {
  const authorized = await context.input.authorization.authorize({
    kind: 'admit',
    request: context.input.request,
    body: request.admission,
  });
  if (!authorized.ok) {
    return json(
      { ok: false, code: authorized.code, message: authorized.message },
      { status: authorized.status },
    );
  }
  const lifecycleId = request.admission.scope.lifecycle_id;
  const loaded = await context.input.store.load(lifecycleId);
  const recovery = loaded.state.recovery.recoveries.get(JSON.stringify(request.admission));
  const status = recoveryStatus(lifecycleId, recovery);
  return json(status, { status: 200 });
}

function recoveryStatus(
  lifecycleId: string,
  recovery:
    | ReturnType<RouterAbEd25519YaoProductRegistrationStateV1['recovery']['recoveries']['get']>
    | undefined,
): RouterAbEd25519YaoRecoveryStatusV1 {
  if (!recovery) return { stage: 'missing', lifecycle_id: lifecycleId };
  switch (recovery.kind) {
    case 'admitting':
    case 'admission_failed':
    case 'superseded':
      return { stage: 'missing', lifecycle_id: lifecycleId };
    case 'admitted':
    case 'executing':
    case 'execution_interrupted':
    case 'execution_failed':
      return {
        stage: 'admitted',
        lifecycle_id: lifecycleId,
        admission_receipt: recovery.admissionReceipt,
      };
    case 'staged':
    case 'activating':
    case 'activation_failed':
      return {
        stage: 'executed',
        lifecycle_id: lifecycleId,
        admission_receipt: recovery.admissionReceipt,
        execution_result: recovery.result,
      };
    case 'promoted':
      return {
        stage: 'promoted',
        lifecycle_id: lifecycleId,
        admission_receipt: recovery.admissionReceipt,
        execution_result: recovery.result,
        activation_receipt: recovery.activationReceipt,
      };
  }
}

async function runWarmRecoveryBootstrapRequest(
  context: RecoveryRequestScopedContext,
  request: RouterAbEd25519YaoWarmRecoveryBootstrapRequestV1,
): Promise<Response> {
  const authorized = await context.input.authorization.authorize({
    kind: 'bootstrap',
    request: context.input.request,
    body: request,
  });
  if (!authorized.ok) {
    return json(
      { ok: false, code: authorized.code, message: authorized.message },
      { status: authorized.status },
    );
  }
  if (authorized.authorization.kind === 'wallet_recovery') {
    return json(
      {
        ok: false,
        code: 'wallet_session_claims_invalid',
        message: 'warm recovery requires a Wallet Session',
      },
      { status: 401 },
    );
  }
  const activeCapability = await context.input.capabilities.resolveActiveCapability({
    kind: 'router_ab_ed25519_yao_active_capability_lookup_v1',
    walletId: request.walletId,
    nearEd25519SigningKeyId: request.nearEd25519SigningKeyId,
    signerSlot: request.signerSlot,
    signingWorkerId: request.signingWorkerId,
    participantIds: request.participantIds,
  });
  if (!activeCapability.ok) {
    return json(
      { ok: false, code: activeCapability.code, message: activeCapability.message },
      { status: activeCapability.code === 'unknown_capability' ? 404 : 409 },
    );
  }
  const response = await buildWarmRecoveryBootstrapResponse({
    request,
    authorization: authorized.authorization,
    capability: activeCapability.capability,
    linkedAuthorities: context.input.linkedAuthorities ?? null,
  });
  if (!response) {
    return json(
      {
        ok: false,
        code: 'continuity_mismatch',
        message: 'active Ed25519 Yao capability does not match the Wallet Session lifecycle',
      },
      { status: 409 },
    );
  }
  return json(response, { status: 200 });
}

async function runRecoveryRequest(
  context: RecoveryRequestScopedContext,
  request: Exclude<
    RecoveryRequest,
    { readonly kind: 'warm_bootstrap' } | { readonly kind: 'status' }
  >,
): Promise<RecoveryResponse> {
  switch (request.kind) {
    case 'admit':
      return await runAdmissionRequest(context, request.value);
    case 'execute':
      return await runExecutionRequest(context, request.value);
    case 'activate':
      return await runActivationRequest(context, request.value);
  }
}

async function runAdmissionRequest(
  context: RecoveryRequestScopedContext,
  request: RouterAbEd25519YaoRecoveryAdmissionRequestV1,
): Promise<RecoveryResponse> {
  const first = await runAdmissionTwoPhase(context, request);
  if (first.kind !== 'rejected' || first.value.ok || first.value.code !== 'unknown_capability') {
    return mapAdmissionResult(first);
  }

  // The signer row holds the capability. An admission suspends it in the
  // recovery state, so it is stored there first.
  const resolved = await context.input.capabilities.rehydrateActiveCapability({
    kind: 'router_ab_ed25519_yao_active_capability_lookup_v1',
    walletId: request.application_binding.wallet_id,
    nearEd25519SigningKeyId: request.application_binding.near_ed25519_signing_key_id,
    signerSlot: request.application_binding.key_creation_signer_slot,
    signingWorkerId: request.scope.signing_worker_id,
    participantIds: request.participant_ids,
  });
  if (!resolved.ok) return activeCapabilityResolutionFailure(resolved);
  return mapAdmissionResult(await runAdmissionTwoPhase(context, request));
}

async function runAdmissionTwoPhase(
  context: RecoveryRequestScopedContext,
  request: RouterAbEd25519YaoRecoveryAdmissionRequestV1,
): Promise<
  RouterAbEd25519YaoRegistrationTwoPhaseRunResultV1<
    RouterAbEd25519YaoRecoveryAdmissionClaimV1,
    RecoveryResponse,
    AuthorizationFailure | RouterAbEd25519YaoRecoveryFailure
  >
> {
  const run = new RecoveryAdmissionRequestRun(context, request);
  return await runRouterAbEd25519YaoRegistrationTwoPhaseV1<
    RouterAbEd25519YaoRecoveryAdmissionClaimV1,
    RouterAbEd25519YaoRecoveryBackendResult,
    RecoveryResponse,
    AuthorizationFailure | RouterAbEd25519YaoRecoveryFailure
  >({
    lifecycleId: request.scope.lifecycle_id,
    store: context.input.store,
    prepare: run.prepare.bind(run),
    backend: run.backend.bind(run),
    complete: run.complete.bind(run),
  });
}

function activeCapabilityResolutionFailure(
  resolution: Extract<
    Awaited<ReturnType<RouterAbEd25519YaoActiveCapabilityResolverV1['resolveActiveCapability']>>,
    { readonly ok: false }
  >,
): RouterAbEd25519YaoRecoveryFailure {
  switch (resolution.code) {
    case 'invalid_lookup':
      return { ok: false, status: 400, code: 'invalid_request', message: resolution.message };
    case 'unknown_capability':
      return { ok: false, status: 404, code: 'unknown_capability', message: resolution.message };
    case 'capability_conflict':
      return { ok: false, status: 409, code: 'capability_conflict', message: resolution.message };
  }
}

async function runExecutionRequest(
  context: RecoveryRequestScopedContext,
  request: RecoveryExecuteRequest,
): Promise<RecoveryResponse> {
  const run = new RecoveryExecutionRequestRun(context, request);
  const result = await runRouterAbEd25519YaoRegistrationTwoPhaseV1<
    RouterAbEd25519YaoRecoveryExecuteClaimV1,
    RouterAbEd25519YaoRecoveryBackendResult,
    RecoveryResponse,
    AuthorizationFailure | RouterAbEd25519YaoRecoveryFailure
  >({
    lifecycleId: request.binding.lifecycle.lifecycle_id,
    store: context.input.store,
    prepare: run.prepare.bind(run),
    backend: run.backend.bind(run),
    complete: run.complete.bind(run),
  });
  return mapExecutionResult(result);
}

async function runActivationRequest(
  context: RecoveryRequestScopedContext,
  request: RouterAbEd25519YaoRecoveryActivationRequestV1,
): Promise<RecoveryResponse> {
  const run = new RecoveryActivationRequestRun(context, request);
  const result = await runRouterAbEd25519YaoRegistrationTwoPhaseV1<
    RouterAbEd25519YaoRecoveryActivationClaimV1,
    RouterAbEd25519YaoRecoveryBackendResult,
    RecoveryResponse,
    AuthorizationFailure | RouterAbEd25519YaoRecoveryFailure
  >({
    lifecycleId: request.binding.lifecycle.lifecycle_id,
    store: context.input.store,
    prepare: run.prepare.bind(run),
    backend: run.backend.bind(run),
    complete: run.complete.bind(run),
  });
  return mapActivationResult(result);
}

function mapAdmissionResult(
  result: RouterAbEd25519YaoRegistrationTwoPhaseRunResultV1<
    RouterAbEd25519YaoRecoveryAdmissionClaimV1,
    RecoveryResponse,
    AuthorizationFailure | RouterAbEd25519YaoRecoveryFailure
  >,
): RecoveryResponse {
  switch (result.kind) {
    case 'committed':
    case 'completed':
    case 'rejected':
      return result.value;
    case 'preclaim_version_mismatch':
      return stateConflictFailure('admission_failed', 'preclaim', result.key);
    case 'backend_uncertain':
      return backendUncertainFailure('admission_failed', result.message);
    case 'terminal_version_mismatch':
      return stateConflictFailure('admission_failed', 'terminal', result.key);
  }
}

function mapExecutionResult(
  result: RouterAbEd25519YaoRegistrationTwoPhaseRunResultV1<
    RouterAbEd25519YaoRecoveryExecuteClaimV1,
    RecoveryResponse,
    AuthorizationFailure | RouterAbEd25519YaoRecoveryFailure
  >,
): RecoveryResponse {
  switch (result.kind) {
    case 'committed':
    case 'completed':
    case 'rejected':
      return result.value;
    case 'preclaim_version_mismatch':
      return stateConflictFailure('execution_failed', 'preclaim', result.key);
    case 'backend_uncertain':
      return backendUncertainFailure('execution_failed', result.message);
    case 'terminal_version_mismatch':
      return stateConflictFailure('execution_failed', 'terminal', result.key);
  }
}

function mapActivationResult(
  result: RouterAbEd25519YaoRegistrationTwoPhaseRunResultV1<
    RouterAbEd25519YaoRecoveryActivationClaimV1,
    RecoveryResponse,
    AuthorizationFailure | RouterAbEd25519YaoRecoveryFailure
  >,
): RecoveryResponse {
  switch (result.kind) {
    case 'committed':
    case 'completed':
    case 'rejected':
      return result.value;
    case 'preclaim_version_mismatch':
      return activationStateConflictFailure('preclaim', result.key);
    case 'backend_uncertain':
      return backendUncertainFailure('activation_failed', result.message);
    case 'terminal_version_mismatch':
      return activationStateConflictFailure('terminal', result.key);
  }
}

function stateConflictFailure(
  code: 'admission_failed' | 'execution_failed',
  phase: 'preclaim' | 'terminal',
  key: Extract<
    RouterAbEd25519YaoProductRegistrationPartitionedStateCommitResultV1,
    { readonly kind: 'version_mismatch' }
  >['key'],
): RouterAbEd25519YaoRecoveryFailure {
  return {
    ok: false,
    status: phase === 'preclaim' ? 409 : 503,
    code,
    message:
      phase === 'preclaim'
        ? `Yao recovery claim conflicted on ${key}`
        : `Yao recovery terminal state is uncertain after a ${key} conflict`,
  };
}

function activationStateConflictFailure(
  phase: 'preclaim' | 'terminal',
  key: Extract<
    RouterAbEd25519YaoProductRegistrationPartitionedStateCommitResultV1,
    { readonly kind: 'version_mismatch' }
  >['key'],
): RouterAbEd25519YaoRecoveryFailure {
  return {
    ok: false,
    status: phase === 'preclaim' ? 409 : 503,
    code: 'activation_failed',
    message:
      phase === 'preclaim'
        ? `Yao recovery activation claim conflicted on ${key}`
        : `Yao recovery activation terminal state is uncertain after a ${key} conflict`,
  };
}

function backendUncertainFailure(
  code: 'admission_failed' | 'execution_failed' | 'activation_failed',
  message: string,
): RouterAbEd25519YaoRecoveryFailure {
  return { ok: false, status: 503, code, message };
}

async function parseRecoveryRequest(
  request: Request,
): Promise<RecoveryRequest | { readonly response: Response }> {
  const raw = await readJson(request);
  const pathname = new URL(request.url).pathname;
  if (pathname === ROUTER_AB_ED25519_YAO_WARM_RECOVERY_BOOTSTRAP_PATH_V1) {
    const parsed = parseRouterAbEd25519YaoWarmRecoveryBootstrapRequestV1(raw);
    return parsed.ok
      ? { kind: 'warm_bootstrap', value: parsed.value }
      : {
          response: json(
            { ok: false, code: parsed.code, message: parsed.message },
            { status: 400 },
          ),
        };
  }
  if (pathname === ROUTER_AB_ED25519_YAO_RECOVERY_ADMISSION_PATH_V1) {
    const parsed = parseRouterAbEd25519YaoRecoveryAdmissionRequestV1(raw);
    return parsed.ok
      ? { kind: 'admit', value: parsed.value }
      : {
          response: json(
            { ok: false, code: parsed.code, message: parsed.message },
            { status: 400 },
          ),
        };
  }
  if (pathname === ROUTER_AB_ED25519_YAO_RECOVERY_EXECUTE_PATH_V1) {
    const parsed = parseRouterAbEd25519YaoRecoveryActivationExecuteRequestV1(raw);
    return parsed.ok
      ? { kind: 'execute', value: parsed.value }
      : {
          response: json(
            { ok: false, code: parsed.code, message: parsed.message },
            { status: 400 },
          ),
        };
  }
  if (pathname === ROUTER_AB_ED25519_YAO_RECOVERY_ACTIVATE_PATH_V1) {
    const parsed = parseRouterAbEd25519YaoRecoveryActivationRequestV1(raw);
    return parsed.ok
      ? { kind: 'activate', value: parsed.value }
      : {
          response: json(
            { ok: false, code: parsed.code, message: parsed.message },
            { status: 400 },
          ),
        };
  }
  if (pathname === ROUTER_AB_ED25519_YAO_RECOVERY_STATUS_PATH_V1) {
    const parsed = parseRouterAbEd25519YaoRecoveryStatusRequestV1(raw);
    return parsed.ok
      ? { kind: 'status', value: parsed.value }
      : {
          response: json(
            { ok: false, code: parsed.code, message: parsed.message },
            { status: 400 },
          ),
        };
  }
  return {
    response: json({ ok: false, code: 'not_found', message: 'Not found' }, { status: 404 }),
  };
}

function resolveTrace(request: Request): TraceResolution {
  const parsed = parseRouterAbTraceContextV1(request.headers.get(ROUTER_AB_TRACE_ID_HEADER_V1));
  if (parsed.ok) return parsed;
  if (parsed.reason === 'missing') return { ok: true, value: createRouterAbTraceContextV1() };
  return { ok: false, message: parsed.message };
}

function recoveryResponse(result: RecoveryResponse): Response {
  return result.ok
    ? json(result.value, { status: result.status })
    : json({ ok: false, code: result.code, message: result.message }, { status: result.status });
}
