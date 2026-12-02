import type { Page } from '@playwright/test';
import { build, type Plugin } from 'esbuild';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { injectImportMap } from '../../setup/bootstrap';

// Renders a part of the account menu from today's source in a test page. The menu reads
// `useSeams()` from `../../context`; the bundle reads `seamsContextStub.ts` in its place, so a
// check gives the wallet, the login state and the session refresh itself.

const repoRoot = path.resolve(import.meta.dirname, '../../..');
const contextStub = fileURLToPath(new URL('./seamsContextStub.ts', import.meta.url));

const seamsContextStub: Plugin = {
  name: 'seams-context-stub',
  setup(builder) {
    builder.onResolve({ filter: /^\.\.\/\.\.\/context$/ }, (args) =>
      args.importer.includes(`${path.sep}AccountMenuButton${path.sep}`)
        ? { path: contextStub }
        : undefined,
    );
  },
};

const bundles = new Map<string, Promise<string>>();

function bundle(fixture: URL): Promise<string> {
  const entry = fileURLToPath(fixture);
  let built = bundles.get(entry);
  if (!built) {
    built = build({
      entryPoints: [entry],
      bundle: true,
      write: false,
      format: 'esm',
      platform: 'browser',
      target: 'es2022',
      jsx: 'automatic',
      loader: { '.css': 'empty' },
      external: ['react', 'react-dom', 'react-dom/client', 'react/jsx-runtime'],
      tsconfig: path.join(repoRoot, 'packages/mpc-wallet/tsconfig.json'),
      plugins: [seamsContextStub],
    }).then((result) => result.outputFiles[0]!.text);
    bundles.set(entry, built);
  }
  return built;
}

/** Opens the test page, gives the fixture `state` as `window[name]`, and runs the fixture. */
export async function renderFixture(
  page: Page,
  baseURL: string | undefined,
  fixture: URL,
  name: string,
  state: unknown,
): Promise<void> {
  if (!baseURL) throw new Error('The browser check needs the test web server');
  await injectImportMap(page, { frontendUrl: baseURL });
  await page.goto(baseURL);
  await page.evaluate(({ key, value }) => Object.assign(window, { [key]: value }), {
    key: name,
    value: state,
  });
  await page.addScriptTag({ type: 'module', content: await bundle(fixture) });
}
