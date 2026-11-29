import { build } from 'esbuild';
import { Miniflare } from 'miniflare';
import { randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { mkdir, mkdtemp, readFile, readdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath, pathToFileURL } from 'node:url';

// The Auth Worker of the intended test system: the real Worker over a local D1 database. It
// trusts the local publishable key, and the local Gateway trusts its key set. Two test routes
// stand for work of an operator: the copy of the wallet's methods into auth, and the mailbox.

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

async function loadModules() {
  const directory = await mkdtemp(path.join(tmpdir(), 'seams-intended-auth-'));
  const outfile = path.join(directory, 'auth-worker.mjs');
  await build({
    stdin: {
      contents: `
        export { createAuthWorker } from './packages/host/src/authWorkerEnv';
        export { accountFrameHtml } from './packages/auth/src/origin/document';
        export { copyWalletMethodsToAuth } from './packages/host/src/migration/copyWalletMethodsToAuth';
        export { generateTokenSigningJwk, importTokenSigner, issueRemovalNotice } from './packages/auth/src/proofs/tokens';
      `,
      resolveDir: repoRoot,
      loader: 'ts',
    },
    outfile,
    bundle: true,
    format: 'esm',
    platform: 'node',
    target: 'es2022',
    alias: { '@shared': path.join(repoRoot, 'packages/shared-ts/src') },
  });
  return await import(pathToFileURL(outfile).href);
}

/** The account frame of the Wallet origin, and the client that a test page loads to sign up. */
async function writeAccountOrigin(directory, html) {
  await mkdir(directory, { recursive: true });
  await writeFile(path.join(directory, 'index.html'), html);
  await build({
    entryPoints: {
      'account-frame': path.join(repoRoot, 'packages/auth/src/origin/main.ts'),
      'auth-client': path.join(repoRoot, 'packages/auth/src/client/index.ts'),
    },
    outdir: directory,
    bundle: true,
    format: 'esm',
    platform: 'browser',
    target: 'es2022',
    tsconfig: path.join(repoRoot, 'packages/auth/tsconfig.json'),
  });
}

async function openAuthDatabase() {
  const runtime = new Miniflare({
    modules: true,
    script: 'export default {};',
    d1Databases: ['DB'],
    port: 0,
  });
  const database = await runtime.getD1Database('DB');
  const directory = path.join(repoRoot, 'packages/auth/migrations/d1-auth');
  for (const name of (await readdir(directory)).sort()) {
    const sql = (await readFile(path.join(directory, name), 'utf8')).replace(/^--.*$/gm, '');
    const statements = sql.split(/;\s*$/m).map((statement) => statement.trim());
    await database.batch(statements.filter(Boolean).map((sql) => database.prepare(sql)));
  }
  return database;
}

/** The D1 file of the local Gateway: the one SQLite file there that has a wallets table. */
async function openGatewayDatabase(stateRoot) {
  const directory = path.join(stateRoot, 'v3/d1/miniflare-D1DatabaseObject');
  for (const name of await readdir(directory)) {
    if (!name.endsWith('.sqlite') || name.startsWith('metadata')) continue;
    const database = new DatabaseSync(path.join(directory, name), { readOnly: true });
    const table = database
      .prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'wallets'")
      .get();
    if (table) return database;
    database.close();
  }
  throw new Error('The local Gateway database was not found');
}

function readOnlyD1(database) {
  return {
    prepare: (sql) => ({
      bind: (...values) => ({
        all: async () => ({ results: database.prepare(sql).all(...values) }),
      }),
    }),
  };
}

async function readBody(request) {
  const chunks = [];
  for await (const chunk of request) chunks.push(chunk);
  return Buffer.concat(chunks);
}

/** Prepares the keys first, because the Gateway needs the key set when it starts. */
export async function prepareIntendedAuthWorker(authUrl) {
  const modules = await loadModules();
  const signingJwk = await modules.generateTokenSigningJwk();
  const { publicJwk } = await modules.importTokenSigner(signingJwk);
  const gatewayVariables = {
    AUTH_ISSUER: authUrl,
    AUTH_JWKS_JSON: JSON.stringify({ keys: [publicJwk] }),
  };

  async function start(options) {
    const account = { authApiUrl: authUrl, rpId: 'localhost', purposes: {} };
    await writeAccountOrigin(options.accountDirectory, modules.accountFrameHtml(account));
    const database = await openAuthDatabase();
    const mailbox = [];
    const worker = await modules.createAuthWorker(
      {
        AUTH_DB: database,
        WALLET_LOCAL_DEPLOYMENT_JSON: JSON.stringify({
          credential: {
            apiKeyId: 'local-wallet-publishable-key',
            publishableKey: options.publishableKey,
            allowedOrigins: [options.appOrigin, options.walletOrigin],
            scopes: ['accounts.create'],
          },
          deployment: {
            orgId: options.orgId,
            projectId: options.projectId,
            environmentId: options.environmentId,
            // The scope of the auth records is the environment key. The Gateway's records carry
            // the environment ID, and the copy keeps it.
            environmentKey: options.environmentId,
            signingRootVersion: 'default',
          },
          tenantRoot: {
            identityDigestB64u: 'local',
            custodyLineageB64u: 'local',
            signingRootId: options.environmentId,
          },
        }),
        AUTH_ISSUER: authUrl,
        AUTH_APP_NAME: 'Seams intended test',
        AUTH_RP_ID: 'localhost',
        AUTH_ACCOUNT_ORIGINS: options.walletOrigin,
        AUTH_TOKEN_SIGNING_JWK: JSON.stringify(signingJwk),
        AUTH_EMAIL_CODE_SECRET: randomBytes(32).toString('hex'),
        AUTH_AUDIENCES_JSON: JSON.stringify({
          wallet: {
            statementFactors: ['webauthn', 'email_code'],
            purposes: {
              add_to_wallet: { en: 'add a way into your wallet', ja: 'ウォレットへの追加' },
              create_wallet: { en: 'create your wallet', ja: 'ウォレットの作成' },
              wallet_unlock: { en: 'unlock your wallet', ja: 'ウォレットのロック解除' },
            },
          },
        }),
      },
      { sendEmail: async (message) => void mailbox.push(message) },
    );

    const testRoutes = {
      '/test/copy-wallet-methods': async () => {
        const gateway = await openGatewayDatabase(options.gatewayStateRoot);
        try {
          return await modules.copyWalletMethodsToAuth({
            source: readOnlyD1(gateway),
            target: database,
            namespace: 'seams-local',
          });
        } finally {
          gateway.close();
        }
      },
      /** Sends the removal notice of each method of an account, and answers the statuses. */
      '/test/removal-notices': async ({ accountId }) => {
        const subscriberUrl = `${options.gatewayUrl}/wallet/method-removal`;
        const signer = await modules.importTokenSigner(signingJwk);
        const { results } = await database
          .prepare('SELECT method_id, kind FROM auth_methods WHERE account_id = ? ORDER BY 1')
          .bind(String(accountId))
          .all();
        const statuses = [];
        for (const { method_id: methodId, kind } of results) {
          const notice = await modules.issueRemovalNotice(signer, {
            issuer: authUrl,
            nowMs: Date.now(),
            ttlMs: 60_000,
            subscriberUrl,
            accountId: String(accountId),
            methodId,
            method: kind,
            removalId: `removal:${methodId}`,
          });
          const answer = await fetch(subscriberUrl, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ accountId, notice }),
          });
          statuses.push(answer.status);
        }
        return { statuses: statuses.sort() };
      },
      /** The last code for an address, or the one for a challenge of the audience wallet. */
      '/test/code': async ({ challenge, email }) => {
        const row = await database
          .prepare('SELECT email FROM auth_email_codes WHERE challenge = ? OR email = ?')
          .bind(String(challenge), String(email))
          .first();
        const message = row && mailbox.findLast((sent) => sent.to === row.email);
        return { code: message?.text.match(/\b[0-9]{6}\b/)?.[0] ?? null };
      },
    };

    const server = createServer(async (request, response) => {
      const url = new URL(request.url, authUrl);
      const body = request.method === 'GET' ? undefined : await readBody(request);
      const testRoute = testRoutes[url.pathname];
      const answer = testRoute
        ? Response.json(await testRoute(JSON.parse(body.toString() || '{}')))
        : await worker(
            new Request(url, { method: request.method, headers: request.headers, body }),
          );
      response.writeHead(answer.status, Object.fromEntries(answer.headers));
      response.end(Buffer.from(await answer.arrayBuffer()));
    });
    await new Promise((resolve) =>
      server.listen(Number(new URL(authUrl).port), '127.0.0.1', resolve),
    );
  }

  return { gatewayVariables, start };
}
