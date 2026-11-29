import { parseAuthJwks, type AuthJwks } from '../../../auth/src/proofs/tokens';

/**
 * The Auth Worker whose messages this wallet server accepts. The issuer and the keys are
 * configuration. One Auth Worker can serve several environments, so each message must name the
 * environment of this server.
 */
export type AuthWorkerTrust = {
  readonly issuer: string;
  readonly jwks: AuthJwks;
  readonly environmentId: string;
};

/** Reads the two variables of the Gateway. A deployment with no Auth Worker sets neither. */
export function parseAuthWorkerTrust(
  issuer: string | undefined,
  jwksJson: string | undefined,
  environmentId: string,
): AuthWorkerTrust | null {
  if (!issuer && !jwksJson) return null;
  if (!issuer || !jwksJson) throw new Error('AUTH_ISSUER and AUTH_JWKS_JSON must be set together');
  const jwks = parseAuthJwks(JSON.parse(jwksJson));
  if (!jwks?.keys.length) throw new Error('AUTH_JWKS_JSON is not a key set of an Auth Worker');
  return { issuer, jwks, environmentId };
}
