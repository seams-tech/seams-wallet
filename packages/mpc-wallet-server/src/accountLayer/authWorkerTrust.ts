import { parseAuthJwks, type AuthJwks } from '../../../auth/src/proofs/tokens';

/** The Auth Worker whose statements this wallet server accepts. It is configuration. */
export type AuthWorkerTrust = { readonly issuer: string; readonly jwks: AuthJwks };

/** Reads the two variables of the Gateway. A deployment with no Auth Worker sets neither. */
export function parseAuthWorkerTrust(
  issuer: string | undefined,
  jwksJson: string | undefined,
): AuthWorkerTrust | null {
  if (!issuer && !jwksJson) return null;
  if (!issuer || !jwksJson) throw new Error('AUTH_ISSUER and AUTH_JWKS_JSON must be set together');
  const jwks = parseAuthJwks(JSON.parse(jwksJson));
  if (!jwks?.keys.length) throw new Error('AUTH_JWKS_JSON is not a key set of an Auth Worker');
  return { issuer, jwks };
}
