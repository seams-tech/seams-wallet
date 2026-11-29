import { base64UrlDecode } from '@shared/utils/base64';
import { isArray, isPlainObject, isString } from '@shared/utils/validation';

/**
 * The login of a project's customers: Seams Auth, or the shop's own login. The checkout reads
 * only a signed token (a JWT) and the key set (JWKS) of its issuer.
 */
export type IdentityConfig = {
  readonly issuer: string;
  readonly jwksUrl: string;
  /** The `aud` that a token for this project has. For Seams Auth: the project ID. */
  readonly audience: string;
  /** The `typ` header that a login token has, when the issuer sets one: `seams-login+jwt`. */
  readonly tokenType?: string;
  /**
   * The `env` claim that a login token has, when one audience has several environments. For
   * Seams Auth: the environment ID. Without it, a login of a test environment also counts here.
   */
  readonly environment?: string;
};

export type Customer = {
  readonly issuer: string;
  readonly subject: string;
  readonly email: string | null;
};

const JWKS_TTL_MS = 5 * 60_000;
/** A token with an unknown key loads the key set again, at most once in this time. */
const JWKS_RELOAD_MS = 60_000;
const CLOCK_ALLOWANCE_SECONDS = 30;

const ALGORITHMS = {
  ES256: {
    import: { name: 'ECDSA', namedCurve: 'P-256' },
    verify: { name: 'ECDSA', hash: 'SHA-256' },
  },
  RS256: {
    import: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    verify: { name: 'RSASSA-PKCS1-v1_5' },
  },
} as const;

type Algorithm = keyof typeof ALGORITHMS;

/** True for an https URL, or an http URL of this computer for a local run. */
export function isHttpsUrl(value: unknown): value is string {
  if (!isString(value)) return false;
  try {
    const url = new URL(value);
    const local = url.hostname === 'localhost' || url.hostname === '127.0.0.1';
    return url.protocol === 'https:' || (url.protocol === 'http:' && local);
  } catch {
    return false;
  }
}

/** Checks the identity of a project configuration. */
export function parseIdentityConfig(input: unknown): IdentityConfig {
  if (!isPlainObject(input)) throw new Error('identity is an object');
  const { issuer, jwksUrl, audience, tokenType, environment } = input;
  if (!isHttpsUrl(issuer) || !isHttpsUrl(jwksUrl)) {
    throw new Error('identity.issuer and identity.jwksUrl are https URLs');
  }
  if (!isString(audience) || !audience) throw new Error('identity.audience is text');
  if (tokenType !== undefined && !(isString(tokenType) && tokenType)) {
    throw new Error('identity.tokenType is text');
  }
  if (environment !== undefined && !(isString(environment) && environment)) {
    throw new Error('identity.environment is text');
  }
  return {
    issuer,
    jwksUrl,
    audience,
    ...(isString(tokenType) ? { tokenType } : {}),
    ...(isString(environment) ? { environment } : {}),
  };
}

type CachedKeys = { readonly jwks: unknown; readonly loadedAtMs: number };

/** Loads and caches the key set of each identity. */
export function createJwksCache(fetcher: typeof fetch, now: () => number) {
  const cache = new Map<string, CachedKeys>();
  return {
    /** The key set, from the cache when it is fresh. `reload`: the caller met an unknown key. */
    async get(url: string, reload = false): Promise<unknown> {
      const cached = cache.get(url);
      const age = cached ? now() - cached.loadedAtMs : Number.POSITIVE_INFINITY;
      if (cached && age < (reload ? JWKS_RELOAD_MS : JWKS_TTL_MS)) return cached.jwks;
      const response = await fetcher(url, { signal: AbortSignal.timeout(10_000) });
      if (!response.ok) throw new Error(`The key set at ${url} answered ${response.status}`);
      const jwks: unknown = await response.json();
      cache.set(url, { jwks, loadedAtMs: now() });
      return jwks;
    },
  };
}

export type JwksCache = ReturnType<typeof createJwksCache>;

function decodeJson(part: string): Record<string, unknown> | null {
  try {
    const value: unknown = JSON.parse(new TextDecoder().decode(base64UrlDecode(part)));
    return isPlainObject(value) ? value : null;
  } catch {
    return null;
  }
}

function findKey(jwks: unknown, kid: unknown, algorithm: Algorithm): JsonWebKey | null {
  const keys = isPlainObject(jwks) && isArray(jwks.keys) ? jwks.keys : [];
  const kty = algorithm === 'ES256' ? 'EC' : 'RSA';
  const key = keys.find(
    (candidate) =>
      isPlainObject(candidate) &&
      candidate.kty === kty &&
      (kid === undefined || candidate.kid === kid) &&
      (candidate.use === undefined || candidate.use === 'sig'),
  );
  return isPlainObject(key) ? (key as JsonWebKey) : null;
}

async function signatureValid(
  key: JsonWebKey,
  algorithm: Algorithm,
  signed: string,
  signature: string,
) {
  try {
    const { kty, crv, x, y, n, e } = key;
    const publicKey = await crypto.subtle.importKey(
      'jwk',
      { kty, crv, x, y, n, e },
      ALGORITHMS[algorithm].import,
      false,
      ['verify'],
    );
    return await crypto.subtle.verify(
      ALGORITHMS[algorithm].verify,
      publicKey,
      base64UrlDecode(signature),
      new TextEncoder().encode(signed),
    );
  } catch {
    return false;
  }
}

/**
 * The customer of a login token, or null when the token is not valid for this identity: a bad
 * signature, another issuer or audience, another token type, or an expired token. A customer
 * with no valid token pays as a guest.
 */
export async function verifyIdentityToken(
  token: string,
  identity: IdentityConfig,
  jwksCache: JwksCache,
  nowMs: number,
): Promise<Customer | null> {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [headerPart, claimsPart, signaturePart] = parts as [string, string, string];
  const header = decodeJson(headerPart);
  const claims = decodeJson(claimsPart);
  if (!header || !claims) return null;
  const algorithm = header.alg;
  if (algorithm !== 'ES256' && algorithm !== 'RS256') return null;
  if (identity.tokenType !== undefined && header.typ !== identity.tokenType) return null;
  let key = findKey(await jwksCache.get(identity.jwksUrl), header.kid, algorithm);
  // The issuer can have a new key.
  key ??= findKey(await jwksCache.get(identity.jwksUrl, true), header.kid, algorithm);
  if (
    !key ||
    !(await signatureValid(key, algorithm, `${headerPart}.${claimsPart}`, signaturePart))
  ) {
    return null;
  }
  const nowSeconds = nowMs / 1000;
  const audiences = isArray(claims.aud) ? claims.aud : [claims.aud];
  if (claims.iss !== identity.issuer || !audiences.includes(identity.audience)) return null;
  if (identity.environment !== undefined && claims.env !== identity.environment) return null;
  if (typeof claims.exp !== 'number' || claims.exp <= nowSeconds) return null;
  if (typeof claims.nbf === 'number' && claims.nbf > nowSeconds + CLOCK_ALLOWANCE_SECONDS)
    return null;
  if (typeof claims.iat === 'number' && claims.iat > nowSeconds + CLOCK_ALLOWANCE_SECONDS)
    return null;
  if (!isString(claims.sub) || !claims.sub) return null;
  return {
    issuer: identity.issuer,
    subject: claims.sub,
    email: isString(claims.email) ? claims.email : null,
  };
}

/**
 * The check of a one-tap proof: a statement of the identity's issuer that the customer proved a
 * method to the audience `checkout` for one challenge. The host gives it, because the statement
 * is a format of Seams Auth. It answers the subject of a valid statement, or null.
 */
export type CheckoutProofCheck = (
  statement: string,
  check: { readonly jwks: unknown; readonly issuer: string; readonly challenge: string },
) => Promise<{ readonly subject: string } | null>;
