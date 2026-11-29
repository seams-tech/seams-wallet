#!/usr/bin/env node
// Packs @seams/checkout as npm publishes it, and checks the packed files: each path exists,
// imports only its own files (and React for /react), and type-checks for a consumer that has no
// Seams package but this one. Run the build of the package first.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const packageDirectory = path.join(root, 'packages/checkout');
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'checkout-pack-'));
const PATHS = ['./client', './react', './server'];

try {
  const [packed] = JSON.parse(
    execFileSync('npm', ['pack', '--pack-destination', work, '--json'], {
      cwd: packageDirectory,
      encoding: 'utf8',
      env: { ...process.env, npm_config_cache: path.join(work, 'npm-cache') },
    }),
  );
  const installed = path.join(work, 'node_modules/@seams/checkout');
  fs.mkdirSync(installed, { recursive: true });
  execFileSync('tar', [
    '-xzf',
    path.join(work, packed.filename),
    '-C',
    installed,
    '--strip-components=1',
  ]);

  const manifest = JSON.parse(fs.readFileSync(path.join(installed, 'package.json'), 'utf8'));
  assert.deepEqual(Object.keys(manifest.exports).sort(), [
    './client',
    './package.json',
    './react',
    './server',
  ]);
  assert.equal(manifest.dependencies, undefined, 'the checkout has no required dependency');
  assert.ok(fs.existsSync(path.join(installed, 'LICENSE.md')), 'the license is packed');

  const files = fs
    .readdirSync(installed, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => path.join(entry.parentPath, entry.name));
  for (const file of files) {
    const name = path.relative(installed, file);
    assert.ok(!name.endsWith('.map'), `${name} is a source map`);
    // The Worker and the frame are parts of the host. A shop must not get them.
    assert.ok(!/(^|\/)(worker|frame)\//.test(name), `${name} is server or frame code`);
    if (!/\.(js|d\.ts)$/.test(name)) continue;
    const source = fs.readFileSync(file, 'utf8');
    for (const [, specifier] of source.matchAll(/(?:from|import)\s*\(?\s*["']([^"']+)["']/g)) {
      const react = specifier === 'react' && /\/react\//.test(name);
      assert.ok(specifier.startsWith('.') || react, `${name} imports ${specifier}`);
      if (react) continue;
      const target = path.resolve(path.dirname(file), specifier);
      const found = [target, `${target}.d.ts`, `${target}/index.d.ts`].some(
        (option) => fs.existsSync(option) && fs.statSync(option).isFile(),
      );
      assert.ok(found, `${name} imports ${specifier}, which is not packed`);
    }
  }
  for (const entry of PATHS) {
    const { types, import: code } = manifest.exports[entry];
    for (const target of [types, code])
      assert.ok(fs.existsSync(path.join(installed, target)), `${entry}: ${target}`);
  }
  // The server path runs in Node, and has no browser code at load.
  const server = path.join(installed, manifest.exports['./server'].import);
  const loaded = await import(server);
  assert.deepEqual(Object.keys(loaded).sort(), [
    'CheckoutServerError',
    'SIGNATURE_HEADER',
    'createCheckoutServer',
    'verifyOrderEvent',
  ]);

  fs.writeFileSync(
    path.join(work, 'consumer.ts'),
    `import { createCheckout, type CheckoutIdentity, type HeadlessCheckout } from '@seams/checkout/client';
import { CheckoutHost } from '@seams/checkout/react';
import { createCheckoutServer, verifyOrderEvent } from '@seams/checkout/server';
declare const identity: CheckoutIdentity;
const checkout = createCheckout({ checkoutOrigin: 'https://checkout.example', publishableKey: 'pk', identity });
export const opened: Promise<{ readonly kind: string }> = checkout.open({ clientToken: 'cot', locale: 'ja' });
export const headless: HeadlessCheckout = checkout.headless(document.body, { clientToken: 'cot' });
export const host = CheckoutHost({ checkout, clientToken: 'cot' });
export const order = createCheckoutServer({ checkoutOrigin: 'https://checkout.example', secretKey: 'sk' }).createOrder({
  reference: 'a', currency: 'JPY', lines: [{ name: 'Cake', unitAmount: 100, quantity: 1 }],
});
export const event = verifyOrderEvent({ body: '', signature: null, secret: 's' });
// @ts-expect-error the browser sets no amount
checkout.open({ clientToken: 'cot', amount: 1 });
`,
  );
  fs.writeFileSync(
    path.join(work, 'tsconfig.json'),
    JSON.stringify({
      compilerOptions: {
        target: 'es2022',
        module: 'esnext',
        moduleResolution: 'bundler',
        strict: true,
        noEmit: true,
        lib: ['es2022', 'dom', 'dom.iterable'],
        types: [],
        // Only React's types come from this repository. No path maps to a Seams source.
        paths: { react: [path.join(root, 'node_modules/@types/react')] },
      },
      files: ['consumer.ts'],
    }),
  );
  execFileSync(path.join(root, 'node_modules/.bin/tsrs'), ['-p', work], {
    cwd: root,
    stdio: 'inherit',
  });
  console.log(`[check-packed-checkout] passed: ${files.length} files`);
} finally {
  fs.rmSync(work, { recursive: true, force: true });
}
