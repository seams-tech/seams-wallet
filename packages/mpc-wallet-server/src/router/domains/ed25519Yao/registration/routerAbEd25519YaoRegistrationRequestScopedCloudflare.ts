import type {
  RouterAbEd25519YaoAdmissionCompanionWriteV1,
  RouterAbEd25519YaoRegistrationAdmissionSourceV1,
  RouterAbEd25519YaoStartedDispatchRootV1,
  RouterAbEd25519YaoVerifiedRegistrationAdmissionResultV1,
} from '../capabilityLifecycle/routerAbEd25519YaoProductRegistration';
import type { VerifiedNearRegistrationContinuationV1 } from './routerAbEd25519YaoRegistrationIntentAuthorization';
import {
  parseRouterAbEd25519YaoRegistrationActivationExecuteRequestV1,
  parseRouterAbEd25519YaoRegistrationAdmissionRequestV1,
  ROUTER_AB_ED25519_YAO_REGISTRATION_ADMISSION_PATH_V1,
  ROUTER_AB_ED25519_YAO_REGISTRATION_EXECUTE_PATH_V1,
  type RouterAbEd25519YaoActivationAdmissionReceiptV1,
  type RouterAbEd25519YaoActivationExecuteRequestV1,
  type RouterAbEd25519YaoActivationResultV1,
  type RouterAbEd25519YaoBytes32V1,
  type RouterAbEd25519YaoRegistrationAdmissionRequestV1,
} from '@protocol/router-ab/routerAbEd25519Yao';
import {
  createRouterAbTraceContextV1,
  parseRouterAbTraceContextV1,
  ROUTER_AB_TRACE_ID_HEADER_V1,
  type RouterAbTraceContextV1,
} from '@protocol/router-ab/routerAbTraceContext';
import type { Variant } from '@shared/utils/variant';
import { json, readJson } from '../../../framework/http';
import { recordRegistrationPromiseTiming } from '../../../framework/registrationTiming';
import type {
  RouterAbEd25519YaoRegistrationBackendResult,
  RouterAbEd25519YaoRegistrationFailure,
  RouterAbEd25519YaoRegistrationServiceResult,
} from './routerAbEd25519YaoRegistration';
import { InMemoryRouterAbEd25519YaoRegistrationService } from './routerAbEd25519YaoRegistration';
import {
  InMemoryRouterAbEd25519YaoRegistrationIntentAuthorizationAdapter,
  routerAbEd25519YaoBearerCredentialDigestV1,
} from './routerAbEd25519YaoRegistrationIntentAuthorization';
import { routerAbEd25519YaoExecutionMatchesAdmissionV1 } from './routerAbEd25519YaoRegistration';
import {
  type RouterAbEd25519YaoRegistrationExecutionAuthorityV1,
  pinRouterAbEd25519YaoRegistrationDispatchRootV1,
  routerAbEd25519YaoRegistrationResultFromRouterAnswerV1,
} from './routerAbEd25519YaoRegistrationExecutionRecord';
import type { RouterAbEd25519YaoPinnedRegistrationBackend } from './routerAbEd25519YaoHttpRegistrationBackend';
import {
  routerAbEd25519YaoRegistrationSigningRootIdV1,
  type RouterAbEd25519YaoTenantRootWireV1,
} from '../routerAbEd25519YaoGatewayEnvelope';
import {
  routerAbEd25519YaoAdmittedRegistrationAuthorityV1,
  type RouterAbEd25519YaoProductRegistrationPartitionedStateStoreV1,
} from '../capabilityLifecycle/routerAbEd25519YaoProductRegistrationPartitionedStateStore';

/** A ceremony commit that loses its CAS race is applied once more to a fresh read. */
export const MAX_DETERMINISTIC_COMMIT_ATTEMPTS = 2;

export type RouterAbEd25519YaoRegistrationRequestScopedCloudflareInputV1 = {
  readonly request: Request;
  readonly authorizeContinuation?: (input: {
    readonly lifecycleId: string;
    readonly credential: string;
  }) => Promise<VerifiedNearRegistrationContinuationV1 | null>;
  readonly store: RouterAbEd25519YaoProductRegistrationPartitionedStateStoreV1;
  readonly backend: RouterAbEd25519YaoPinnedRegistrationBackend;
};

type RouterAbEd25519YaoRegistrationAdmissionReceiptV1 =
  RouterAbEd25519YaoActivationAdmissionReceiptV1<'registration'>;
type RouterAbEd25519YaoRegistrationExecuteRequestV1 =
  RouterAbEd25519YaoActivationExecuteRequestV1<'registration'>;
type RouterAbEd25519YaoRegistrationResultV1 = RouterAbEd25519YaoActivationResultV1<'registration'>;

type RegistrationRequest =
  | {
      readonly kind: 'admit';
      readonly value: RouterAbEd25519YaoRegistrationAdmissionRequestV1;
    }
  | {
      readonly kind: 'execute';
      readonly value: RouterAbEd25519YaoRegistrationExecuteRequestV1;
    };

type RegistrationServiceResponse =
  | RouterAbEd25519YaoRegistrationServiceResult<RouterAbEd25519YaoRegistrationAdmissionReceiptV1>
  | RouterAbEd25519YaoRegistrationServiceResult<RouterAbEd25519YaoRegistrationResultV1>
  | AuthorizationFailure;

type AuthorizationFailure = {
  readonly ok: false;
  readonly status: 401 | 403 | 409 | 429 | 503;
  readonly code: string;
  readonly message: string;
};

type TraceResolution =
  | { readonly ok: true; readonly value: RouterAbTraceContextV1 }
  | { readonly ok: false; readonly message: string };

type RegistrationExecutionTimingV1 = {
  readonly credentialDigestMs: number;
  readonly d1AdmissionReadMs: number;
  readonly routerExecutionMs: number;
  readonly routerServerTiming: string | null;
  readonly resultReconstructionMs: number;
};

export type RouterAbEd25519YaoTimedRegistrationExecutionResultV1 = {
  readonly result:
    | RouterAbEd25519YaoRegistrationServiceResult<RouterAbEd25519YaoRegistrationResultV1>
    | AuthorizationFailure;
  readonly timing: RegistrationExecutionTimingV1;
};

type TimedRegistrationExecutionResultV1 = RouterAbEd25519YaoTimedRegistrationExecutionResultV1;

export async function handleRouterAbEd25519YaoRegistrationRequestScopedCloudflareV1(
  input: RouterAbEd25519YaoRegistrationRequestScopedCloudflareInputV1,
): Promise<Response> {
  if (input.request.method !== 'POST') {
    return json(
      { ok: false, code: 'method_not_allowed', message: 'Method not allowed' },
      { status: 405 },
    );
  }
  const trace = resolveTrace(input.request);
  if (!trace.ok)
    return json({ ok: false, code: 'invalid_trace_id', message: trace.message }, { status: 400 });
  const parsed = await parseRegistrationRequest(input.request);
  if ('response' in parsed) return parsed.response;
  const lifecycleId = registrationLifecycleId(parsed);
  if (lifecycleId === null) {
    return json(
      { ok: false, code: 'invalid_registration', message: 'registration lifecycle_id is required' },
      { status: 400 },
    );
  }
  try {
    const continuationFailure = await refreshContinuationAuthority(input, lifecycleId);
    if (continuationFailure) return registrationResultResponse(continuationFailure);
    if (parsed.kind === 'admit') {
      return registrationResultResponse(await runAdmissionRequest(input, parsed.value));
    }
    const execution = await runExecutionRequest(input, parsed.value, trace.value);
    return registrationResultResponse(execution.result, execution.timing);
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

async function refreshContinuationAuthority(
  input: RouterAbEd25519YaoRegistrationRequestScopedCloudflareInputV1,
  lifecycleId: string,
): Promise<AuthorizationFailure | null> {
  const match = /^Bearer (wst_[A-Za-z0-9_-]+)$/.exec(
    input.request.headers.get('authorization') || '',
  );
  if (!match) return null;
  const credential = match[1];
  const verified =
    credential && input.authorizeContinuation
      ? await input.authorizeContinuation({ lifecycleId, credential })
      : null;
  if (!verified)
    return {
      ok: false,
      status: 403,
      code: 'registration_continuation_rejected',
      message: 'NEAR registration requires the active founding authentication method',
    };
  for (let attempt = 0; attempt < MAX_DETERMINISTIC_COMMIT_ATTEMPTS; attempt += 1) {
    const loaded = await input.store.load(lifecycleId);
    const result = await new InMemoryRouterAbEd25519YaoRegistrationIntentAuthorizationAdapter(
      loaded.state.authorization,
    ).bindVerifiedContinuation(verified);
    if (!result.ok) return { ok: false, status: 403, code: result.code, message: result.message };
    const committed = await input.store.commit({
      lifecycleId,
      state: loaded.state,
      baseline: loaded.baseline,
      companionWrite: null,
    });
    if (committed.kind === 'stored') return null;
  }
  return {
    ok: false,
    status: 409,
    code: 'registration_continuation_contended',
    message: 'NEAR registration continuation changed concurrently',
  };
}

async function runAdmissionRequest(
  input: RouterAbEd25519YaoRegistrationRequestScopedCloudflareInputV1,
  request: RouterAbEd25519YaoRegistrationAdmissionRequestV1,
): Promise<RegistrationServiceResponse> {
  const admitted = await admitRouterAbEd25519YaoRegistrationV1<AuthorizationFailure>({
    lifecycleId: request.scope.lifecycle_id,
    authorize: async (authorization) => {
      const authorized = await authorization.authorize({
        kind: 'admit',
        request: input.request,
        body: request,
      });
      return authorized.ok ? { ok: true, admissionRequest: request } : authorized;
    },
    startedDispatchRoot: null,
    companionWrite: null,
    serverTiming: [],
    store: input.store,
    backend: input.backend,
  });
  return admitted.ok ? { ok: true, status: 200, value: admitted.value } : admitted;
}

type RouterAbEd25519YaoRegistrationAdmittedV1 = Variant<
  RouterAbEd25519YaoVerifiedRegistrationAdmissionResultV1,
  'ok',
  true
>;

/**
 * Admits one registration with a single ceremony commit. `admit` has no
 * effect outside this Gateway, and its receipt leaves only after this commit
 * stores the admitted state. So nothing is stored before the backend call:
 * an admission that fails or stops leaves no claim, and a retry admits
 * afresh. A CAS conflict reloads the ceremony and applies the same receipt
 * again, so a concurrent exact admission gets the stored receipt and any
 * other admission of the lifecycle is refused. The tenant root is resolved
 * once, for a fresh admission, and pinned with it. A companion write commits
 * in the same batch.
 */
export async function admitRouterAbEd25519YaoRegistrationV1<
  TRefusal extends { readonly ok: false },
>(input: {
  readonly lifecycleId: string;
  readonly authorize: (
    authorization: InMemoryRouterAbEd25519YaoRegistrationIntentAuthorizationAdapter,
  ) => Promise<
    | {
        readonly ok: true;
        readonly admissionRequest: RouterAbEd25519YaoRegistrationAdmissionRequestV1;
      }
    | TRefusal
  >;
  /** The session that the registration's setup minted. Without one the backend mints it. */
  readonly mintedSessionId?: RouterAbEd25519YaoBytes32V1;
  readonly startedDispatchRoot: RouterAbEd25519YaoStartedDispatchRootV1 | null;
  readonly companionWrite: RouterAbEd25519YaoAdmissionCompanionWriteV1 | null;
  readonly serverTiming: Array<readonly [string, number]>;
  readonly store: RouterAbEd25519YaoProductRegistrationPartitionedStateStoreV1;
  readonly backend: RouterAbEd25519YaoPinnedRegistrationBackend;
}): Promise<
  RouterAbEd25519YaoRegistrationAdmittedV1 | TRefusal | RouterAbEd25519YaoRegistrationFailure
> {
  const lifecycleId = input.lifecycleId;
  let backendResult: RouterAbEd25519YaoRegistrationBackendResult | null = null;
  let dispatchRoot: RouterAbEd25519YaoTenantRootWireV1 | null = null;
  for (let attempt = 0; attempt < MAX_DETERMINISTIC_COMMIT_ATTEMPTS; attempt += 1) {
    const loaded = await recordRegistrationPromiseTiming({
      sink: input.serverTiming,
      name: 'yao_admission_state_read',
      startedAtMs: Date.now(),
      promise: input.store.loadRegistration(lifecycleId),
    });
    const bound = await recordRegistrationPromiseTiming({
      sink: input.serverTiming,
      name: 'yao_admission_authorization',
      startedAtMs: Date.now(),
      promise: input.authorize(
        new InMemoryRouterAbEd25519YaoRegistrationIntentAuthorizationAdapter(
          loaded.state.authorization,
        ),
      ),
    });
    if (!bound.ok) return bound;

    const service = new InMemoryRouterAbEd25519YaoRegistrationService(
      input.backend,
      loaded.state.registration,
    );
    const preparation = service.prepareAdmit(bound.admissionRequest);
    if (preparation.kind === 'completed') {
      return {
        ok: true,
        status: 200,
        admissionRequest: bound.admissionRequest,
        value: preparation.value,
        companionWrite: 'not_committed',
        executionAdmission: {
          kind: 'snapshot',
          authority: routerAbEd25519YaoAdmittedRegistrationAuthorityV1(loaded.state, lifecycleId),
        },
      };
    }
    if (preparation.kind === 'failed') return preparation.failure;

    if (dispatchRoot === null) {
      const signingRootId = routerAbEd25519YaoRegistrationSigningRootIdV1(bound.admissionRequest);
      const started = input.startedDispatchRoot;
      if (
        started !== null &&
        (started.signingRootId.signing_root_id !== signingRootId.signing_root_id ||
          started.signingRootId.root_share_epoch !== signingRootId.root_share_epoch)
      ) {
        return {
          ok: false,
          status: 503,
          code: 'admission_failed',
          message: 'registration tenant root was read for another signing root ID',
        };
      }
      try {
        // The root read can start before admission. Measure only its remaining wait.
        dispatchRoot = await recordRegistrationPromiseTiming({
          sink: input.serverTiming,
          name: 'yao_admission_root_wait',
          startedAtMs: Date.now(),
          promise: started
            ? started.dispatchRoot
            : input.backend.resolveRegistrationDispatchRoot(signingRootId),
        });
      } catch (error: unknown) {
        return {
          ok: false,
          status: 503,
          code: 'admission_failed',
          message: `registration tenant root is unavailable: ${
            error instanceof Error ? error.message : String(error)
          }`,
        };
      }
    }
    if (backendResult === null) {
      try {
        backendResult = await recordRegistrationPromiseTiming({
          sink: input.serverTiming,
          name: 'yao_admission_backend',
          startedAtMs: Date.now(),
          promise: input.backend.admit(bound.admissionRequest, undefined, input.mintedSessionId),
        });
      } catch (error: unknown) {
        return {
          ok: false,
          status: 503,
          code: 'admission_uncertain',
          message: error instanceof Error ? error.message : String(error),
        };
      }
    }
    const admitted = service.commitAdmit({
      request: bound.admissionRequest,
      claim: preparation.claim,
      outcome: { kind: 'backend_response', result: backendResult },
    });
    if (!admitted.ok) return admitted;
    pinRouterAbEd25519YaoRegistrationDispatchRootV1(
      loaded.state.registration,
      lifecycleId,
      dispatchRoot,
    );

    const committed = await recordRegistrationPromiseTiming({
      sink: input.serverTiming,
      name: 'yao_admission_commit',
      startedAtMs: Date.now(),
      promise: input.store.commitRegistration(
        loaded,
        input.companionWrite?.(bound.admissionRequest) ?? null,
      ),
    });
    if (committed.kind === 'stored') {
      return {
        ok: true,
        status: 200,
        admissionRequest: bound.admissionRequest,
        value: admitted.value,
        companionWrite: input.companionWrite ? 'committed' : 'not_committed',
        executionAdmission: {
          kind: 'snapshot',
          authority: routerAbEd25519YaoAdmittedRegistrationAuthorityV1(loaded.state, lifecycleId),
        },
      };
    }
  }
  return {
    ok: false,
    status: 503,
    code: 'admission_uncertain',
    message: 'Yao registration admission remained contended after one reconciliation',
  };
}

/**
 * Checks the execute against this Gateway's admission, then asks the Router
 * to run it once, on the tenant root pinned at admission. The Router owns the
 * execution: it claims it in its wallet object, records the terminal answer
 * before replying, answers an exact retry from that record, and replays a run
 * cut short once its claim lapses. An execute never looks the active root up
 * again, so a completed execution's answer outlives the root's lineage.
 */
async function runExecutionRequest(
  input: RouterAbEd25519YaoRegistrationRequestScopedCloudflareInputV1,
  request: RouterAbEd25519YaoRegistrationExecuteRequestV1,
  trace: RouterAbTraceContextV1,
): Promise<TimedRegistrationExecutionResultV1> {
  const credentialStartedAt = performance.now();
  const credential = await routerAbEd25519YaoBearerCredentialDigestV1(input.request);
  const credentialDigestMs = elapsedMs(credentialStartedAt);
  if (!credential.ok) {
    return timedExecutionResult(credential.result, {
      credentialDigestMs,
      d1AdmissionReadMs: 0,
      routerExecutionMs: 0,
      routerServerTiming: null,
      resultReconstructionMs: 0,
    });
  }
  return await executeRouterAbEd25519YaoAdmittedRegistrationV1({
    store: input.store,
    admission: { kind: 'stored' },
    backend: input.backend,
    request,
    credentialDigestSha256Hex: credential.digestSha256Hex,
    credentialDigestMs,
    trace,
  });
}

/**
 * Runs one admitted registration for the holder of its credential. The
 * execute route takes the credential from its bearer. A respond that carries
 * the execute request takes it from the signed setup that it just verified.
 */
export async function executeRouterAbEd25519YaoAdmittedRegistrationV1(
  input: Pick<RouterAbEd25519YaoRegistrationRequestScopedCloudflareInputV1, 'store' | 'backend'> & {
    readonly admission: RouterAbEd25519YaoRegistrationAdmissionSourceV1;
    readonly request: RouterAbEd25519YaoRegistrationExecuteRequestV1;
    readonly credentialDigestSha256Hex: string;
    readonly credentialDigestMs: number;
    readonly trace: RouterAbTraceContextV1;
  },
): Promise<RouterAbEd25519YaoTimedRegistrationExecutionResultV1> {
  const { request, trace } = input;
  const credential = { digestSha256Hex: input.credentialDigestSha256Hex };
  const lifecycleId = request.binding.lifecycle.lifecycle_id;
  const timing = {
    credentialDigestMs: input.credentialDigestMs,
    d1AdmissionReadMs: 0,
    routerExecutionMs: 0,
    routerServerTiming: null,
    resultReconstructionMs: 0,
  };
  const admissionStartedAt = performance.now();
  const admission = input.admission;
  let authority: RouterAbEd25519YaoRegistrationExecutionAuthorityV1 | null;
  switch (admission.kind) {
    case 'stored': {
      const loaded = await input.store.loadRegistration(lifecycleId);
      authority = routerAbEd25519YaoAdmittedRegistrationAuthorityV1(loaded.state, lifecycleId);
      break;
    }
    case 'snapshot':
      authority = admission.authority;
      break;
    default:
      return assertNeverAdmissionSource(admission);
  }
  const timingBeforeRouter = { ...timing, d1AdmissionReadMs: elapsedMs(admissionStartedAt) };
  if (!authority) {
    return timedExecutionResult(
      executionRefusal('unknown_registration', 'registration admission was not found'),
      timingBeforeRouter,
    );
  }
  if (!routerAbEd25519YaoExecutionMatchesAdmissionV1(request, authority.admissionReceipt)) {
    return timedExecutionResult(
      executionRefusal(
        'binding_mismatch',
        'registration execution does not match the admitted binding',
      ),
      timingBeforeRouter,
    );
  }
  if (authority.credentialDigestSha256Hex !== credential.digestSha256Hex) {
    return timedExecutionResult(
      executionRefusal(
        'credential_rejected',
        'registration execution credential does not match its admission subject',
      ),
      timingBeforeRouter,
    );
  }
  if (authority.expiresAtMs <= Date.now()) {
    return timedExecutionResult(
      executionRefusal('credential_expired', 'registration intent credential is expired'),
      timingBeforeRouter,
    );
  }
  let backend: RouterAbEd25519YaoRegistrationBackendResult;
  const routerExecutionStartedAt = performance.now();
  try {
    backend = await input.backend.executePinnedRegistration(request, authority, trace);
  } catch (error: unknown) {
    return timedExecutionResult(
      {
        ok: false,
        status: 503,
        code: 'execution_failed',
        message: error instanceof Error ? error.message : String(error),
      },
      { ...timingBeforeRouter, routerExecutionMs: elapsedMs(routerExecutionStartedAt) },
    );
  }
  const routerTiming = {
    ...timingBeforeRouter,
    routerExecutionMs: elapsedMs(routerExecutionStartedAt),
    routerServerTiming: input.backend.takeLastRouterServerTiming?.() ?? null,
  };
  if (!backend.ok && backend.code === 'execution_in_progress') {
    return timedExecutionResult(
      executionRefusal('execution_in_progress', backend.message),
      routerTiming,
    );
  }
  if (!backend.ok && backend.code === 'execution_mismatch') {
    return timedExecutionResult(
      executionRefusal('binding_mismatch', backend.message),
      routerTiming,
    );
  }
  if (isRetryableRegistrationBackendFailure(backend)) {
    return timedExecutionResult(
      {
        ok: false,
        status: 503,
        code: 'execution_failed',
        message: backend.message,
      },
      routerTiming,
    );
  }
  const reconstructionStartedAt = performance.now();
  const terminal = routerAbEd25519YaoRegistrationResultFromRouterAnswerV1({
    backend: input.backend,
    authority,
    request,
    answer: backend,
  });
  return timedExecutionResult(terminal, {
    ...routerTiming,
    resultReconstructionMs: elapsedMs(reconstructionStartedAt),
  });
}

function elapsedMs(startedAt: number): number {
  return Math.max(0, performance.now() - startedAt);
}

function timedExecutionResult(
  result: TimedRegistrationExecutionResultV1['result'],
  timing: RegistrationExecutionTimingV1,
): TimedRegistrationExecutionResultV1 {
  return { result, timing };
}

type ExecutionRefusalCode =
  | 'unknown_registration'
  | 'binding_mismatch'
  | 'credential_rejected'
  | 'credential_expired'
  | 'execution_in_progress';

function executionRefusal(
  code: ExecutionRefusalCode,
  message: string,
): AuthorizationFailure | RouterAbEd25519YaoRegistrationFailure {
  switch (code) {
    case 'unknown_registration':
      return { ok: false, status: 404, code: 'unknown_registration', message };
    case 'binding_mismatch':
      return { ok: false, status: 409, code: 'binding_mismatch', message };
    case 'credential_rejected':
      return { ok: false, status: 403, code: 'registration_intent_subject_mismatch', message };
    case 'credential_expired':
      return { ok: false, status: 403, code: 'registration_intent_credential_expired', message };
    case 'execution_in_progress':
      return { ok: false, status: 409, code: 'execution_in_progress', message };
  }
}

function isRetryableRegistrationBackendFailure(
  result: RouterAbEd25519YaoRegistrationBackendResult,
): result is Extract<RouterAbEd25519YaoRegistrationBackendResult, { readonly ok: false }> {
  return (
    !result.ok &&
    (result.code === 'worker_unavailable' ||
      result.code === 'worker_rejected' ||
      result.code === 'router_execution_retryable')
  );
}

async function parseRegistrationRequest(
  request: Request,
): Promise<RegistrationRequest | { readonly response: Response }> {
  const rawBody = await readJson(request);
  const pathname = new URL(request.url).pathname;
  if (pathname === ROUTER_AB_ED25519_YAO_REGISTRATION_ADMISSION_PATH_V1) {
    return parseAdmissionRequest(rawBody);
  }
  if (pathname === ROUTER_AB_ED25519_YAO_REGISTRATION_EXECUTE_PATH_V1) {
    const parsed = parseRouterAbEd25519YaoRegistrationActivationExecuteRequestV1(rawBody);
    if (!parsed.ok) {
      return {
        response: json({ ok: false, code: parsed.code, message: parsed.message }, { status: 400 }),
      };
    }
    return { kind: 'execute', value: parsed.value };
  }
  return {
    response: json({ ok: false, code: 'not_found', message: 'Not found' }, { status: 404 }),
  };
}

function parseAdmissionRequest(
  rawBody: unknown,
):
  | { readonly kind: 'admit'; readonly value: RouterAbEd25519YaoRegistrationAdmissionRequestV1 }
  | { readonly response: Response } {
  const parsed = parseRouterAbEd25519YaoRegistrationAdmissionRequestV1(rawBody);
  if (!parsed.ok) {
    return {
      response: json({ ok: false, code: parsed.code, message: parsed.message }, { status: 400 }),
    };
  }
  return { kind: 'admit', value: parsed.value };
}

function registrationLifecycleId(input: RegistrationRequest): string | null {
  return input.kind === 'admit'
    ? input.value.scope.lifecycle_id
    : input.value.binding.lifecycle.lifecycle_id;
}

function resolveTrace(request: Request): TraceResolution {
  const parsed = parseRouterAbTraceContextV1(request.headers.get(ROUTER_AB_TRACE_ID_HEADER_V1));
  if (parsed.ok) return parsed;
  if (parsed.reason === 'missing') return { ok: true, value: createRouterAbTraceContextV1() };
  return { ok: false, message: parsed.message };
}

function registrationFailureResponse(
  result: Extract<RegistrationServiceResponse, { ok: false }>,
): Response {
  return json({ ok: false, code: result.code, message: result.message }, { status: result.status });
}

function registrationResultResponse(
  result: RegistrationServiceResponse,
  timing?: RegistrationExecutionTimingV1,
): Response {
  const response = result.ok
    ? json(result.value, { status: result.status })
    : registrationFailureResponse(result);
  if (timing) {
    response.headers.set('Server-Timing', registrationExecutionServerTiming(timing));
    response.headers.set('Timing-Allow-Origin', '*');
  }
  return response;
}

/**
 * The timing of one execution as Server-Timing entries, for a route that
 * reports them in its own header: a respond that ran the execution.
 */
export function routerAbEd25519YaoRegistrationExecutionTimingEntriesV1(
  timing: RouterAbEd25519YaoTimedRegistrationExecutionResultV1['timing'],
): Array<readonly [string, number]> {
  const entries: Array<readonly [string, number]> = [
    ['yao_d1_admission_read', timing.d1AdmissionReadMs],
    ['yao_router_execution', timing.routerExecutionMs],
    ['yao_result_reconstruction', timing.resultReconstructionMs],
  ];
  for (const metric of (timing.routerServerTiming ?? '').split(',')) {
    const parsed = /^\s*([A-Za-z0-9_]+);dur=([0-9.]+)\s*$/u.exec(metric);
    if (parsed?.[1] && parsed[2]) entries.push([parsed[1], Number(parsed[2])]);
  }
  return entries;
}

function registrationExecutionServerTiming(timing: RegistrationExecutionTimingV1): string {
  const gatewayTiming = [
    serverTimingMetric('yao_credential_digest', timing.credentialDigestMs),
    serverTimingMetric('yao_d1_admission_read', timing.d1AdmissionReadMs),
    serverTimingMetric('yao_router_execution', timing.routerExecutionMs),
    serverTimingMetric('yao_result_reconstruction', timing.resultReconstructionMs),
  ];
  if (timing.routerServerTiming) gatewayTiming.push(timing.routerServerTiming);
  return gatewayTiming.join(', ');
}

function serverTimingMetric(name: string, durationMs: number): string {
  return `${name};dur=${durationMs.toFixed(1)}`;
}

function assertNeverAdmissionSource(value: never): never {
  throw new Error(`Unknown registration admission source: ${String(value)}`);
}
