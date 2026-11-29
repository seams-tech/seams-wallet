import { recordRegistrationPromiseTiming, recordRegistrationServerTiming } from '../../../framework/registrationTiming';
import type { WalletSessionHome } from '@protocol/device-linking/contracts';
import { deriveSigningRootId } from '@protocol/threshold/signingRootScope';
import { toOptionalTrimmedString } from '@shared/utils/validation';
import type { Variant } from '@shared/utils/variant';
import {
  buildStoredWalletRegistrationEvmFamilyEcdsaPreparedBranch,
  findStoredWalletRegistrationEvmFamilyEcdsaBranch,
  type StoredWalletRegistrationCeremony,
  type StoredWalletRegistrationSignerBranch,
} from '../../../../core/RegistrationCeremonyStore';
import { registrationPreparationIdFromString } from '../../../../core/registrationContracts';
import type {
  WalletRegistrationSetupEd25519AdmissionV2,
  WalletRegistrationSetupResponseV2,
} from '../../../../core/threeRouteRegistrationContracts';
import {
  routerAbEcdsaStrictRegistrationFactsBindingJson,
  type RouterAbEcdsaStrictRegistrationPort,
} from '../../../domains/ecdsa/routerAbEcdsaStrictRegistration';
import {
  buildRouterAbEd25519YaoProductAdmissionRequestV1,
  mintRouterAbEd25519YaoRegistrationIdentityV1,
  type RouterAbEd25519YaoProductRegistrationRuntimeV1,
} from '../../../domains/ed25519Yao/capabilityLifecycle/routerAbEd25519YaoProductRegistration';
import { isTransientD1Error } from '../../../../storage/d1Retry';
import { isD1TriggerRefusal, isD1UniqueConstraintError } from '../../../../storage/d1Sql';
import type { WalletRegistrationSetupInput } from '../../../domains/walletRegistration/walletRegistrationInputs';
import type {
  RegistrationWalletStarter,
  WalletRegistrationReservationAuthority,
  WalletRegistrationSetupReservationResult,
} from '../../../domains/walletRegistration/walletRegistrationReservation';
import { buildD1EvmFamilyEcdsaRegistrationPrepare } from './d1EvmFamilyEcdsaRegistrationBranch';
import {
  buildRegistrationIntent,
  inferRuntimePolicyScopeFromSigningRoot,
} from './d1RegistrationCeremonyRecords';
import { CloudflareD1RegistrationCeremonyIntentStore } from './d1RegistrationCeremonyStore';
import {
  errorMessage,
  registrationIntentSignerBranches,
  registrationSignerBranchesFromPlan,
  registrationPreparedContextEcdsaChainTargets,
  resolveRegistrationPreparedContextFromPlan,
} from './d1RegistrationSetupSupport';
import {
  buildWalletRegistrationSetupSignature,
  normalizeWalletRegistrationSetupRequest,
  walletRegistrationSetupError,
  walletRegistrationSetupExpiresAtMs,
  walletRegistrationSetupIntentDigest,
} from './d1WalletRegistrationSetup';

type WalletRegistrationSetupDependencies = {
  readonly home: WalletSessionHome;
  readonly reservation: Pick<WalletRegistrationReservationAuthority, 'reserve'> | null;
  readonly store: CloudflareD1RegistrationCeremonyIntentStore;
  readonly ecdsaStrictRegistration: RouterAbEcdsaStrictRegistrationPort;
  /** The runtime of Ed25519 Yao registrations, or `null` when none is configured. */
  readonly ed25519Yao: Pick<
    RouterAbEd25519YaoProductRegistrationRuntimeV1,
    'signingWorkerId' | 'describeRegistrationAdmission'
  > | null;
  readonly startRegistrationWallets: RegistrationWalletStarter | null;
};

export async function executeD1WalletRegistrationSetup(
  input: WalletRegistrationSetupInput,
  dependencies: WalletRegistrationSetupDependencies,
): Promise<WalletRegistrationSetupResponseV2> {
  const serverTiming = input.serverTiming ?? [];
  try {
    const normalized = normalizeWalletRegistrationSetupRequest(input.request);
    if (!normalized.ok) return walletRegistrationSetupError(normalized.code, normalized.message);

    if (!dependencies.reservation)
      return walletRegistrationSetupError(
        'registration_authority_unavailable',
        'Registration reservation authority is required',
      );
    const reserveStartedAtMs = Date.now();
    const admitted = await dependencies.reservation.reserve(input);
    recordRegistrationServerTiming(serverTiming, 'setup_reserve', reserveStartedAtMs);
    if (!admitted.ok) return admitted;
    const reservation = admitted.reservation;
    const wallet = { walletId: reservation.walletId };
    if (
      input.request.wallet?.kind === 'provided' &&
      input.request.wallet.walletId !== wallet.walletId
    ) {
      return walletRegistrationSetupError(
        'reservation_conflict',
        'Registration reservation changed the requested wallet',
      );
    }
    const expiresAtMs = walletRegistrationSetupExpiresAtMs(reservation.reservedAtMs);
    if (Date.now() >= expiresAtMs)
      return walletRegistrationSetupError('registration_expired', 'Registration setup has expired');
    // The reservation fixes the wallet and its home. Address initialization
    // can overlap the ceremony read and write; neither grants signing authority.
    const parallelStartedAtMs = Date.now();
    const [startup, setup] = await Promise.allSettled([
      recordRegistrationPromiseTiming({
        sink: serverTiming,
        name: 'setup_wallet_objects',
        startedAtMs: parallelStartedAtMs,
        promise: dependencies.startRegistrationWallets?.({
          kind: 'objects',
          walletId: wallet.walletId,
          ownershipGeneration: admitted.ownershipGeneration,
        }),
      }),
      recordRegistrationPromiseTiming({
        sink: serverTiming,
        name: 'setup_ceremony',
        startedAtMs: parallelStartedAtMs,
        promise: completeReservedRegistrationSetup(input, dependencies, admitted, normalized, expiresAtMs),
      }),
    ]);
    if (setup.status === 'rejected') throw setup.reason;
    if (!setup.value.ok) return setup.value;
    if (startup.status === 'rejected') throw startup.reason;
    if (dependencies.startRegistrationWallets) {
      try {
        const pairStartedAtMs = Date.now();
        const preparation = await describeCommittedSetupPair(setup.value, dependencies);
        recordRegistrationServerTiming(serverTiming, 'setup_pair_describe', pairStartedAtMs);
        if (preparation.status === 'described') {
          await dependencies.startRegistrationWallets({
            kind: 'pair',
            walletId: wallet.walletId,
            ownershipGeneration: admitted.ownershipGeneration,
            admissionRequest: preparation.admissionRequest,
            admissionReceipt: preparation.admissionReceipt,
            expiresAtMs,
          });
        }
      } catch {
        // The committed setup can execute through ordinary online admission.
        console.warn('[wallet-registration] pair preparation unavailable');
      }
    }
    return setup.value;
  } catch (error: unknown) {
    // The home of the wallet refused this ceremony: another setup of the account took its place.
    if (
      isD1TriggerRefusal(error, 'registration_cancelled') ||
      isD1UniqueConstraintError(error, 'router_ab_yao_versioned_json_cas_guard')
    ) {
      return walletRegistrationSetupError(
        'registration_cancelled',
        'Another setup of this wallet replaced this registration',
      );
    }
    // The route layer maps both codes to a 5xx status and withholds this message.
    return walletRegistrationSetupError(
      isTransientD1Error(error) ? 'storage_unavailable' : 'internal',
      errorMessage(error) || 'Failed to set up wallet registration',
    );
  }
}

async function describeCommittedSetupPair(
  response: Variant<WalletRegistrationSetupResponseV2, 'ok', true>,
  dependencies: Pick<WalletRegistrationSetupDependencies, 'store' | 'ed25519Yao'>,
): Promise<WalletRegistrationSetupEd25519AdmissionV2> {
  switch (response.kind) {
    case 'near_ed25519':
      return response.ed25519;
    case 'evm_family_ecdsa':
      return { status: 'after_proof' };
    case 'near_ed25519_and_evm_family_ecdsa': {
      const ceremony = await dependencies.store.getSetupCeremony(response.registrationCeremonyId);
      if (!ceremony) throw new Error('Committed mixed registration ceremony is missing');
      const branches = registrationSignerBranchesFromPlan(ceremony.signerPlan);
      if (!branches.nearEd25519) throw new Error('Mixed registration has no NEAR branch');
      return describeSetupEd25519Admission(dependencies.ed25519Yao, ceremony, branches.nearEd25519);
    }
    default:
      return assertNeverSetupResponse(response);
  }
}

function assertNeverSetupResponse(value: never): never {
  throw new Error(`Unexpected registration setup response: ${String(value)}`);
}

async function completeReservedRegistrationSetup(
  input: WalletRegistrationSetupInput,
  dependencies: Pick<
    WalletRegistrationSetupDependencies,
    'home' | 'store' | 'ecdsaStrictRegistration' | 'ed25519Yao'
  >,
  admitted: Variant<WalletRegistrationSetupReservationResult, 'ok', true>,
  normalized: Variant<ReturnType<typeof normalizeWalletRegistrationSetupRequest>, 'ok', true>,
  expiresAtMs: number,
): Promise<WalletRegistrationSetupResponseV2> {
  const reservation = admitted.reservation;
  const wallet = { walletId: reservation.walletId };
  const registrationCeremonyId = reservation.ceremonyId;
  const registrationPreparationId = reservation.preparationId;
  const runtimePolicyScope =
    input.runtimePolicyScope ||
    inferRuntimePolicyScopeFromSigningRoot({
      orgId: input.orgId,
      signingRootId: input.signingRootId,
      signingRootVersion: input.signingRootVersion,
    });
  const signingRootId =
    toOptionalTrimmedString(input.signingRootId) ||
    (runtimePolicyScope ? deriveSigningRootId(runtimePolicyScope) : '');
  const signingRootVersion =
    toOptionalTrimmedString(input.signingRootVersion) ||
    runtimePolicyScope?.signingRootVersion ||
    'default';
  if (!signingRootId) {
    return walletRegistrationSetupError('invalid_body', 'registration requires a signing root');
  }

  const registrationOperation = reservation;
  const intent = buildRegistrationIntent({
    completion: normalized.completion,
    nonceB64u: registrationCeremonyId.slice(4),
    walletId: wallet.walletId,
    authMethod: normalized.authMethod,
    signerSelection: normalized.signerSelection,
    foundingWalletAuthMethodId: registrationOperation.walletAuthMethodId,
    ...(runtimePolicyScope ? { runtimePolicyScope } : {}),
    ...(input.request.walletSessionBudget
      ? { walletSessionBudget: input.request.walletSessionBudget }
      : {}),
  });
  const digestB64u = await walletRegistrationSetupIntentDigest(intent);
  const branches = registrationIntentSignerBranches(intent);
  if (!branches.ok) return walletRegistrationSetupError(branches.code, branches.message);
  // NEAR setup is deterministic from the reservation. The insert/read batch
  // returns an exact retry without an earlier absent-record lookup. ECDSA
  // retains its lookup before starting external preparation.
  const existing =
    admitted.lifecycle === 'established' || branches.value.evmFamilyEcdsa
      ? await dependencies.store.getSetupCeremony(registrationCeremonyId)
      : null;
  if (existing) {
    if (
      existing.digestB64u !== digestB64u ||
      existing.expectedOrigin !== input.expectedOrigin ||
      existing.foundingWalletAuthorityId !== reservation.walletAuthorityId ||
      existing.foundingDeviceId !== reservation.deviceId ||
      existing.foundingWalletAuthMethodId !== reservation.walletAuthMethodId ||
      existing.expiresAtMs !== expiresAtMs
    )
      return walletRegistrationSetupError(
        'reservation_conflict',
        'Registration setup conflicts with its reservation',
      );
    if (admitted.lifecycle === 'reserved') {
      await dependencies.store.reserveSetupCeremony(existing, admitted.ownershipGeneration);
    }
    return await setupResponseFromCeremony(input, dependencies, existing);
  }
  if (admitted.lifecycle === 'established')
    return walletRegistrationSetupError(
      'registration_closed',
      'Completed registration setup snapshot is unavailable',
    );
  const ecdsaBranch = branches.value.evmFamilyEcdsa;
  const nearEd25519Branch = branches.value.nearEd25519;
  if (!ecdsaBranch && !nearEd25519Branch) {
    return walletRegistrationSetupError('invalid_body', 'registration signer branch is required');
  }
  if (nearEd25519Branch && !dependencies.ed25519Yao) {
    return walletRegistrationSetupError(
      'not_configured',
      'Ed25519 Yao registration is unavailable',
    );
  }
  /* A mixed plan is stored whole — the plan is what the ceremony agreed
       to — but only its ECDSA branch is prepared here. Respond adds the
       Ed25519 branch once the verified authority determines its scope. */
  const preparedContext = resolveRegistrationPreparedContextFromPlan({
    signerPlan: branches.value.plan,
    runtimePolicyScope,
    signingRootId,
    signingRootVersion,
  });
  if (!preparedContext.ok) {
    return walletRegistrationSetupError(preparedContext.code, preparedContext.message);
  }
  if (ecdsaBranch && !runtimePolicyScope) {
    return walletRegistrationSetupError(
      'invalid_body',
      'ECDSA registration requires an exact runtime policy scope',
    );
  }
  const chainTargets = ecdsaBranch
    ? registrationPreparedContextEcdsaChainTargets(preparedContext.preparedContext)
    : null;
  if (ecdsaBranch && !chainTargets) {
    return walletRegistrationSetupError('invalid_body', 'ECDSA chain targets are required');
  }

  /* ECDSA preparation only, and only when the plan has an ECDSA branch.
       An Ed25519 branch gets its Yao identity below and nothing else before
       the proof: its admission binds the authority scope, so respond derives
       it and issues it over that identity. */
  const ecdsaPrepared =
    ecdsaBranch && chainTargets && runtimePolicyScope
      ? await buildD1EvmFamilyEcdsaRegistrationPrepare({
          registrationPurpose: 'wallet_registration',
          registrationCeremonyId,
          registrationPreparationId: registrationPreparationIdFromString(registrationPreparationId),
          walletId: wallet.walletId,
          signingRootId,
          signingRootVersion,
          chainTargets,
          participantIds: [...ecdsaBranch.participantIds],
          strictRegistration: dependencies.ecdsaStrictRegistration,
          runtimePolicyScope,
        })
      : null;
  if (ecdsaPrepared && !ecdsaPrepared.ok) {
    return walletRegistrationSetupError(ecdsaPrepared.code, ecdsaPrepared.message);
  }

  const storedBranches: StoredWalletRegistrationSignerBranch[] = [];
  if (ecdsaPrepared?.ok && ecdsaBranch)
    storedBranches.push(
      buildStoredWalletRegistrationEvmFamilyEcdsaPreparedBranch({
        branchKey: ecdsaBranch.branchKey,
        ecdsa: {
          kind: ecdsaPrepared.ecdsa.kind,
          chainTargets: ecdsaPrepared.ecdsa.chainTargets,
          prepare: ecdsaPrepared.ecdsa.prepare,
          strictRegistration: ecdsaPrepared.ecdsa.strictRegistration,
          strictRegistrationBindingJson: routerAbEcdsaStrictRegistrationFactsBindingJson(
            ecdsaPrepared.ecdsa.strictRegistration,
          ),
        },
      }),
    );

  const ceremony: StoredWalletRegistrationCeremony = {
    registrationCeremonyId,
    foundingWalletAuthorityId: registrationOperation.walletAuthorityId,
    foundingDeviceId: registrationOperation.deviceId,
    foundingWalletAuthMethodId: registrationOperation.walletAuthMethodId,
    intent,
    digestB64u,
    signerPlan: branches.value.plan,
    preparedContext: preparedContext.preparedContext,
    orgId: toOptionalTrimmedString(input.orgId) || '',
    signingRootId,
    signingRootVersion,
    ...(input.expectedOrigin ? { expectedOrigin: input.expectedOrigin } : {}),
    expiresAtMs,
    /* The proof does not exist yet; respond binds it. */
    authorityState: { kind: 'awaiting_proof', authMethod: normalized.authMethod },
    ed25519YaoMint:
      nearEd25519Branch && dependencies.ed25519Yao
        ? mintRouterAbEd25519YaoRegistrationIdentityV1({
            walletId: wallet.walletId,
            signingWorkerId: dependencies.ed25519Yao.signingWorkerId,
          })
        : null,
    signerState: { kind: 'signer_set_registration', branches: storedBranches },
  };
  const stored = await dependencies.store.reserveSetupCeremony(
    ceremony,
    admitted.ownershipGeneration,
  );
  return await setupResponseFromCeremony(input, dependencies, stored);
}

/**
 * The admission that respond will issue for a passkey plan with a NEAR branch.
 * It follows from the stored ceremony alone, so a setup retry describes the
 * same admission. A failure to describe it withholds the description and
 * nothing else: respond then issues the admission as its first word on it.
 */
async function describeSetupEd25519Admission(
  ed25519Yao: WalletRegistrationSetupDependencies['ed25519Yao'],
  ceremony: StoredWalletRegistrationCeremony,
  branch: NonNullable<ReturnType<typeof registrationSignerBranchesFromPlan>['nearEd25519']>,
): Promise<WalletRegistrationSetupEd25519AdmissionV2> {
  const authMethod = ceremony.intent.authMethod;
  const mint = ceremony.ed25519YaoMint;
  const signingRootId = toOptionalTrimmedString(ceremony.signingRootId);
  const signingRootVersion = toOptionalTrimmedString(ceremony.signingRootVersion);
  if (
    authMethod.kind !== 'passkey' ||
    !ed25519Yao ||
    !mint ||
    !signingRootId ||
    !signingRootVersion
  ) {
    return { status: 'after_proof' };
  }
  const described = await describedEd25519Admission({
    ed25519Yao,
    ceremony,
    branch,
    rpId: authMethod.rpId,
    mint,
    signingRootId,
    signingRootVersion,
  }).catch(withholdEd25519AdmissionDescription);
  return described ?? { status: 'after_proof' };
}

/**
 * Every step that can fail is inside this one promise, so the caller's single
 * catch covers the request as well as the receipt. A wallet id that cannot
 * hold the branch's signing key fails here, and respond reports it as before.
 */
async function describedEd25519Admission(input: {
  readonly ed25519Yao: NonNullable<WalletRegistrationSetupDependencies['ed25519Yao']>;
  readonly ceremony: StoredWalletRegistrationCeremony;
  readonly branch: NonNullable<
    ReturnType<typeof registrationSignerBranchesFromPlan>['nearEd25519']
  >;
  readonly rpId: Variant<
    StoredWalletRegistrationCeremony['intent']['authMethod'],
    'kind',
    'passkey'
  >['rpId'];
  readonly mint: NonNullable<StoredWalletRegistrationCeremony['ed25519YaoMint']>;
  readonly signingRootId: string;
  readonly signingRootVersion: string;
}): Promise<Variant<WalletRegistrationSetupEd25519AdmissionV2, 'status', 'described'> | null> {
  const admissionRequest = await buildRouterAbEd25519YaoProductAdmissionRequestV1({
    registrationCeremonyId: input.ceremony.registrationCeremonyId,
    walletId: input.ceremony.intent.walletId,
    signingRootId: input.signingRootId,
    signingRootVersion: input.signingRootVersion,
    authorityScope: { kind: 'passkey', rpId: input.rpId },
    branch: input.branch,
    signingWorkerId: input.ed25519Yao.signingWorkerId,
    materialActivation: input.mint.materialActivation,
  });
  const described = await input.ed25519Yao.describeRegistrationAdmission(
    admissionRequest,
    input.mint.sessionId,
  );
  return described.ok
    ? { status: 'described', admissionRequest, admissionReceipt: described.value }
    : null;
}

function withholdEd25519AdmissionDescription(): null {
  return null;
}

async function setupResponseFromCeremony(
  input: WalletRegistrationSetupInput,
  dependencies: Pick<WalletRegistrationSetupDependencies, 'home' | 'ed25519Yao'>,
  ceremony: StoredWalletRegistrationCeremony,
): Promise<WalletRegistrationSetupResponseV2> {
  const home = dependencies.home;
  const { signedSetup } = await buildWalletRegistrationSetupSignature({
    signer: input.signer,
    ceremony,
    expectedOrigin: input.expectedOrigin,
  });
  const branches = registrationIntentSignerBranches(ceremony.intent);
  if (!branches.ok) return branches;
  const success = {
    home,
    ok: true as const,
    registrationCeremonyId: ceremony.registrationCeremonyId,
    walletId: String(ceremony.intent.walletId),
    walletAuthMethodId: ceremony.foundingWalletAuthMethodId,
    registrationIntentDigestB64u: ceremony.digestB64u,
    intent: ceremony.intent,
    signedSetup,
  };
  if (!branches.value.evmFamilyEcdsa) {
    if (!branches.value.nearEd25519)
      return walletRegistrationSetupError('invalid_state', 'Registration setup has no signer');
    return {
      ...success,
      kind: 'near_ed25519',
      ed25519: await describeSetupEd25519Admission(
        dependencies.ed25519Yao,
        ceremony,
        branches.value.nearEd25519,
      ),
    };
  }
  if (ceremony.signerState.kind !== 'signer_set_registration')
    return walletRegistrationSetupError(
      'invalid_state',
      'Registration setup signer state is invalid',
    );
  const ecdsa = findStoredWalletRegistrationEvmFamilyEcdsaBranch(ceremony.signerState);
  if (!ecdsa || ecdsa.kind !== 'evm_family_ecdsa_prepared')
    return walletRegistrationSetupError(
      'invalid_state',
      'Registration setup snapshot is not prepared',
    );
  return {
    ...success,
    kind: branches.value.nearEd25519 ? 'near_ed25519_and_evm_family_ecdsa' : 'evm_family_ecdsa',
    ecdsa: {
      kind: ecdsa.derivationKind,
      chainTargets: ecdsa.chainTargets,
      prepare: ecdsa.prepare,
      strictRegistration: ecdsa.strictRegistration,
    },
  };
}
