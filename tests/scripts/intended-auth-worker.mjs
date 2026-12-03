import { build } from 'esbuild';
import { Miniflare } from 'miniflare';
import { randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { mkdir, mkdtemp, readFile, readdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

// The Auth Worker of the intended test system: the real Worker over a local D1 database. It
// trusts the local publishable key, and the local Gateway trusts its key set. The test routes
// give the mailbox, the methods of an account, and the removal notices.

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

async function loadModules() {
  const directory = await mkdtemp(path.join(tmpdir(), 'seams-intended-auth-'));
  const outfile = path.join(directory, 'auth-worker.mjs');
  await build({
    stdin: {
      contents: `
        export { createAuthWorkerHandler } from './packages/host/src/authWorker';
        export {
          createStaticWalletConsoleBindingV1,
          parseStaticWalletConsoleBindingConfigV1,
        } from './packages/host/src/credentials/staticWalletConsoleBinding';
        export { createWalletConsoleOpsClient } from './packages/host/src/credentials/walletConsoleOpsClient';
        export { importCodeKey } from './packages/auth/src/worker/core';
        export { accountFrameHtml } from './packages/auth/src/origin/document';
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
    // The card kit's stylesheets are text that the account frame adopts.
    loader: { '.css': 'text' },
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
    const keyStore = modules.createWalletConsoleOpsClient(
      modules.createStaticWalletConsoleBindingV1(
        modules.parseStaticWalletConsoleBindingConfigV1({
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
            environmentKey: 'dev',
            signingRootVersion: 'default',
          },
          tenantRoot: {
            identityDigestB64u: 'local',
            custodyLineageB64u: 'local',
            signingRootId: options.environmentId,
          },
        }),
      ),
    );
    const signer = await modules.importTokenSigner(signingJwk);
    const text = (en, ja) => ({ en, ja });
    const worker = modules.createAuthWorkerHandler({
      config: {
        issuer: authUrl,
        appName: 'Seams intended test',
        passkeys: { rpId: 'localhost', origins: [options.walletOrigin] },
        signer,
        jwks: { keys: [signer.publicJwk] },
        codeKey: await modules.importCodeKey(randomBytes(32).toString('hex')),
        audiences: {
          wallet: {
            statementFactors: ['webauthn', 'email_code'],
            purposes: {
              add_to_wallet: text('add a way into your wallet', 'ウォレットへの追加'),
              create_wallet: text('create your wallet', 'ウォレットの作成'),
              wallet_unlock: text('unlock your wallet', 'ウォレットのロック解除'),
              transaction_sign: text('approve a transaction', 'トランザクションの承認'),
              export_key: text('export a wallet key', 'ウォレットの鍵のエクスポート'),
              device_link: text(
                'link a new device to your wallet',
                'ウォレットへの新しい端末のリンク',
              ),
              wallet_relocation: text(
                'move your wallet to another region',
                'ウォレットの地域の移動',
              ),
            },
          },
        },
        removalSubscribers: [],
        // The wallet server answers for the method of a recovery and of a linked device.
        walletMethodSource: `${options.gatewayUrl}/wallet/method-source`,
      },
      ports: {
        database,
        sendEmail: async (message) => void mailbox.push(message),
        fetch: (url, init) => fetch(url, init),
        now: Date.now,
      },
      publishableKeyAuth: keyStore.publishableKeyAuth,
      projectEnvironments: keyStore.projectEnvironments,
    });

    const testRoutes = {
      /** The IDs of the active methods of an account. */
      '/test/methods': async ({ accountId }) => {
        const { results } = await database
          .prepare("SELECT method_id FROM auth_methods WHERE account_id = ? AND status = 'active'")
          .bind(String(accountId))
          .all();
        return { methodIds: results.map((row) => row.method_id) };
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
            environmentId: options.environmentId,
            nowMs: Date.now(),
            ttlMs: 60_000,
            subscriberUrl,
            accountId: String(accountId),
            methodId,
            method: kind,
            // Another method of the account proves a removal.
            provenMethodId: results.find((row) => row.method_id !== methodId)?.method_id ?? '',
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
