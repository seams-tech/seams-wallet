import type {
  RouterAbEd25519YaoActivationBindingV1,
  RouterAbEd25519YaoBytes32V1,
  RouterAbEd25519YaoExportAdmissionRequestV1,
  RouterAbEd25519YaoLifecycleScopeV1,
  RouterAbEd25519YaoRecoveryAdmissionRequestV1,
  RouterAbEd25519YaoRegistrationAdmissionRequestV1,
  RouterAbEd25519YaoReissueAdmissionRequestV1,
} from '@protocol/router-ab/routerAbEd25519Yao';
import type { TenantRootActiveLineageV1 } from '../tenantRoot/tenantRootCustodyLineage';
import type { TenantRootIdentityV1 } from '../tenantRoot/tenantRootIdentityResolution';
import type { TenantRootIdentityWireV1 } from '../../../../../host/src/tenant-root/tenantRootIdentity';
import { decodeTenantRootIdentityWireV1 } from '../../../../../host/src/tenant-root/tenantRootIdentity';
import { base64UrlDecode, base64UrlEncode } from '@shared/utils/base64';
import { tenantRootIdentityDigestB64uV1 } from '../../cloudflare/runtime/tenantRootCreationGrant';
import { deriveRouterAbEd25519YaoStableContextBindingV1 } from '@protocol/router-ab/routerAbEd25519YaoDigests';

export type RouterAbEd25519YaoResolvedTenantRootV1 = TenantRootActiveLineageV1 & {
  readonly identity: TenantRootIdentityV1;
};

export type RouterAbEd25519YaoTenantRootWireV1 = {
  readonly identity: TenantRootIdentityWireV1;
  readonly custody_lineage_b64u: string;
};

export function parseRouterAbEd25519YaoTenantRootWireV1(
  input: unknown,
): RouterAbEd25519YaoTenantRootWireV1 | null {
  if (typeof input !== 'object' || input === null || Array.isArray(input)) return null;
  const record = input as Readonly<Record<string, unknown>>;
  if (
    Object.keys(record).length !== 2 ||
    !Object.hasOwn(record, 'identity') ||
    !Object.hasOwn(record, 'custody_lineage_b64u')
  ) return null;
  const identity = decodeTenantRootIdentityWireV1(record.identity);
  const lineage = record.custody_lineage_b64u;
  if (!identity.ok || typeof lineage !== 'string' || !/^[A-Za-z0-9_-]+$/u.test(lineage)) {
    return null;
  }
  try {
    const bytes = base64UrlDecode(lineage);
    if (bytes.length !== 16 || base64UrlEncode(bytes) !== lineage) return null;
  } catch {
    return null;
  }
  return {
    identity: {
      orgId: identity.value.orgId,
      projectId: identity.value.projectId,
      envId: identity.value.envId,
      signingRootId: identity.value.signingRootId,
      signingRootVersion: identity.value.signingRootVersion,
    },
    custody_lineage_b64u: lineage,
  };
}

export async function routerAbEd25519YaoTenantRootWireV1(
  root: RouterAbEd25519YaoResolvedTenantRootV1,
): Promise<RouterAbEd25519YaoTenantRootWireV1> {
  const identityDigestB64u = await tenantRootIdentityDigestB64uV1(root.identity);
  if (identityDigestB64u !== root.identityDigestB64u) {
    throw new Error('Resolved Yao tenant-root identity differs from its active lineage');
  }
  return {
    identity: {
      orgId: root.identity.orgId,
      projectId: root.identity.projectId,
      envId: root.identity.envId,
      signingRootId: root.identity.signingRootId,
      signingRootVersion: root.identity.signingRootVersion,
    },
    custody_lineage_b64u: root.custodyLineageB64u,
  };
}

/**
 * Identifies the signing root that a registration is created under. Its
 * tenant root depends on these two values alone, so it can be read before the
 * admission request exists.
 */
export type RouterAbEd25519YaoRegistrationSigningRootIdV1 = {
  readonly signing_root_id: string;
  readonly root_share_epoch: string;
};

export function routerAbEd25519YaoRegistrationSigningRootIdV1(
  admissionRequest: RouterAbEd25519YaoRegistrationAdmissionRequestV1,
): RouterAbEd25519YaoRegistrationSigningRootIdV1 {
  return {
    signing_root_id: admissionRequest.application_binding.signing_root_id,
    root_share_epoch: admissionRequest.scope.root_share_epoch,
  };
}

export type RouterAbEd25519YaoTenantRootResolutionInputV1 =
  | ({ readonly operation: 'registration' } & RouterAbEd25519YaoRegistrationSigningRootIdV1)
  | {
      readonly operation: 'recovery';
      readonly admissionRequest: RouterAbEd25519YaoRecoveryAdmissionRequestV1;
    }
  | {
      readonly operation: 'export';
      readonly admissionRequest: RouterAbEd25519YaoExportAdmissionRequestV1;
    }
  | {
      readonly operation: 'reissue';
      readonly admissionRequest: RouterAbEd25519YaoReissueAdmissionRequestV1;
    };

export type RouterAbEd25519YaoTenantRootResolverV1 = (
  input: RouterAbEd25519YaoTenantRootResolutionInputV1,
) => Promise<RouterAbEd25519YaoResolvedTenantRootV1>;

export type RouterAbEd25519YaoRegistrationExecuteAdmissionContextV1 =
  RouterAbEd25519YaoRegistrationAdmissionRequestV1;

export type RouterAbEd25519YaoRecoveryExecuteAdmissionContextV1 =
  RouterAbEd25519YaoRecoveryAdmissionRequestV1;

export type RouterAbEd25519YaoExportExecuteAdmissionContextV1 =
  RouterAbEd25519YaoExportAdmissionRequestV1;

/**
 * The ceremony binding that an activation admission issues for its scope.
 * A registration prepares, a recovery and a reissue run as recovery work.
 */
export async function routerAbEd25519YaoActivationBindingV1(
  request: {
    readonly scope: RouterAbEd25519YaoLifecycleScopeV1;
    readonly application_binding: RouterAbEd25519YaoRegistrationAdmissionRequestV1['application_binding'];
    readonly participant_ids: readonly [number, number];
  },
  operation: RouterAbEd25519YaoActivationBindingV1['operation'],
  sessionId: RouterAbEd25519YaoBytes32V1,
): Promise<RouterAbEd25519YaoActivationBindingV1> {
  const lifecycle = {
    lifecycle_id: request.scope.lifecycle_id,
    root_share_epoch: request.scope.root_share_epoch,
    account_id: request.scope.account_id,
    session_id: request.scope.threshold_session_id,
    signer_set_id: request.scope.signer_set_id,
    selected_server_id: request.scope.signing_worker_id,
  };
  const ceremony = {
    session_id: [...sessionId],
    stable_key_context_binding: await deriveRouterAbEd25519YaoStableContextBindingV1(
      request.application_binding,
      request.participant_ids,
    ),
    material_activation: request.scope.material_activation,
  };
  switch (operation) {
    case 'registration':
      return {
        ...ceremony,
        operation,
        lifecycle: {
          ...lifecycle,
          work_kind: 'registration_prepare',
          primitive_request_kind: 'registration',
        },
      };
    case 'recovery':
      return {
        ...ceremony,
        operation,
        lifecycle: { ...lifecycle, work_kind: 'recovery', primitive_request_kind: 'recovery' },
      };
    case 'reissue':
      return {
        ...ceremony,
        operation,
        lifecycle: { ...lifecycle, work_kind: 'reissue', primitive_request_kind: 'recovery' },
      };
  }
}
