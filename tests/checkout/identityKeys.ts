import type { CheckoutProofCheck } from '../../packages/checkout/src/worker/identity';

/** The login of the test shop: an issuer with one ES256 key, as Seams Auth has. */
export const ISSUER = 'https://auth.example.test';
export const JWKS_URL = `${ISSUER}/.well-known/jwks.json`;
export const IDENTITY = {
  issuer: ISSUER,
  jwksUrl: JWKS_URL,
  audience: 'project-1',
  tokenType: 'seams-login+jwt',
};

const encode = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url');

export type TestIssuer = Awaited<ReturnType<typeof createIssuer>>;

/** An issuer that signs login tokens and proof statements, with its key set. */
export async function createIssuer() {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ]);
  const { kty, crv, x, y } = await crypto.subtle.exportKey('jwk', pair.publicKey);
  const jwks = { keys: [{ kty, crv, x, y, kid: 'key-1', alg: 'ES256', use: 'sig' }] };
  async function sign(
    header: Record<string, unknown>,
    claims: Record<string, unknown>,
  ): Promise<string> {
    const signed = `${encode({ alg: 'ES256', kid: 'key-1', ...header })}.${encode(claims)}`;
    const signature = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      pair.privateKey,
      new TextEncoder().encode(signed),
    );
    return `${signed}.${Buffer.from(signature).toString('base64url')}`;
  }
  return {
    jwks,
    /** A login token of `subject`. `change` replaces claims or the header for a bad token. */
    loginToken(subject: string, nowMs: number, change: { claims?: object; header?: object } = {}) {
      const iat = Math.floor(nowMs / 1000);
      return sign(
        { typ: 'seams-login+jwt', ...change.header },
        {
          iss: ISSUER,
          aud: 'project-1',
          sub: subject,
          email: `${subject}@example.com`,
          iat,
          exp: iat + 600,
          ...change.claims,
        },
      );
    },
    /** A proof statement of `subject` for one challenge of the checkout. */
    proof(subject: string, challenge: string, nowMs: number) {
      const iat = Math.floor(nowMs / 1000);
      return sign(
        { typ: 'seams-proof+jwt' },
        { iss: ISSUER, aud: 'seams:proof:checkout', sub: subject, challenge, iat, exp: iat + 300 },
      );
    },
    /** The key set at the issuer's URL. */
    serve(url: string): Promise<Response> | null {
      return url === JWKS_URL ? Promise.resolve(Response.json(jwks)) : null;
    },
  };
}

/**
 * A proof check as the host gives it: here it only reads the statement. The real one, with the
 * signature check of Seams Auth, is tested in the host's tests.
 */
export const readProof: CheckoutProofCheck = async (statement, check) => {
  const claims = JSON.parse(Buffer.from(statement.split('.')[1] ?? '', 'base64url').toString());
  return claims.challenge === check.challenge && check.issuer === ISSUER
    ? { subject: claims.sub }
    : null;
};
