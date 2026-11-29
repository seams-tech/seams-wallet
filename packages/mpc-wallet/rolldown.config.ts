// Rolldown config exporting an array of build entries.
import { BUILD_PATHS } from './build-paths.ts';
import * as path from 'path';
import * as fs from 'fs';
import { pathToFileURL } from 'url';

// NOTE: Rolldown's `preserveModulesRoot` is sensitive to relative paths; when it
// can't resolve the root cleanly it will preserve `client/src/...` (or similar)
// into the output. Use absolute roots so dist paths match `sdk/package.json`
// export maps (e.g. `dist/esm/index.js`, `dist/esm/core/...`).
const SDK_ROOT_ABS = process.cwd();
const CLIENT_SRC_ROOT_ABS = path.resolve(SDK_ROOT_ABS, 'src');
const CLIENT_PLUGINS_ROOT_ABS = path.resolve(SDK_ROOT_ABS, 'src/plugins');
const WALLET_STATIC_ASSETS_ROOT_ABS = path.resolve(SDK_ROOT_ABS, 'src/static/wallet-assets');
const WALLET_STATIC_ASSET_FILES = [
  'wallet-shims.js',
  'wallet-service.css',
] as const;
const PREACT_CONFIRMATION_CSS_FILES = [
  'confirmation-primitives.css',
  'confirm-header.css',
  'confirmation-body.css',
  'passkey-registration.css',
  'email-otp.css',
  'confirm-content.css',
  'transaction-tree.css',
  'confirmation-modal.css',
  'confirmation-drawer.css',
  'export-private-key.css',
  'transaction-review.css',
] as const;
const NEAR_SIGNER_WASM_JS_ABS = path.resolve(
  SDK_ROOT_ABS,
  '../../wasm/near_signer/pkg/wasm_signer_worker.js',
);
const NEAR_SIGNER_WASM_DTS_ABS = path.resolve(
  SDK_ROOT_ABS,
  '../../wasm/near_signer/pkg/wasm_signer_worker.d.ts',
);
const NEAR_SIGNER_WASM_JS_OUT = 'wasm/near_signer/pkg/wasm_signer_worker.js';
const NEAR_SIGNER_WASM_DTS_OUT = 'wasm/near_signer/pkg/wasm_signer_worker.d.ts';
const ED25519_YAO_CLIENT_WASM_JS_ABS = path.resolve(
  SDK_ROOT_ABS,
  '../../crates/router-ab-ed25519-yao-client/pkg/router_ab_ed25519_yao_client.js',
);
const ED25519_YAO_CLIENT_WASM_DTS_ABS = path.resolve(
  SDK_ROOT_ABS,
  '../../crates/router-ab-ed25519-yao-client/pkg/router_ab_ed25519_yao_client.d.ts',
);
const ED25519_YAO_CLIENT_WASM_JS_OUT =
  'wasm/router_ab_ed25519_yao_client/pkg/router_ab_ed25519_yao_client.js';
const ED25519_YAO_CLIENT_WASM_DTS_OUT =
  'wasm/router_ab_ed25519_yao_client/pkg/router_ab_ed25519_yao_client.d.ts';
const ECDSA_CLIENT_WASM_JS_ABS = path.resolve(
  SDK_ROOT_ABS,
  '../../wasm/router_ab_ecdsa_client/pkg/router_ab_ecdsa_client.js',
);
const ECDSA_CLIENT_WASM_DTS_ABS = path.resolve(
  SDK_ROOT_ABS,
  '../../wasm/router_ab_ecdsa_client/pkg/router_ab_ecdsa_client.d.ts',
);
const ECDSA_CLIENT_WASM_JS_OUT = 'wasm/router_ab_ecdsa_client/pkg/router_ab_ecdsa_client.js';
const ECDSA_CLIENT_WASM_DTS_OUT = 'wasm/router_ab_ecdsa_client/pkg/router_ab_ecdsa_client.d.ts';

const toPosixPath = (p: string): string => p.split(path.sep).join('/');
const stripExt = (p: string): string => p.replace(/\.[^/.]+$/, '');
const stripLeadingDotDots = (p: string): string => {
  let out = p;
  while (out.startsWith('../')) out = out.slice(3);
  return out;
};
const preservedModuleOut = (opts: { facadeModuleId: string; rootAbs: string }) => {
  const facadeAbs = path.resolve(opts.facadeModuleId);
  if (facadeAbs === NEAR_SIGNER_WASM_JS_ABS) return NEAR_SIGNER_WASM_JS_OUT;
  if (facadeAbs === ED25519_YAO_CLIENT_WASM_JS_ABS) return ED25519_YAO_CLIENT_WASM_JS_OUT;
  if (facadeAbs === ECDSA_CLIENT_WASM_JS_ABS) return ECDSA_CLIENT_WASM_JS_OUT;

  const rel = toPosixPath(path.relative(opts.rootAbs, facadeAbs));
  return `${stripExt(stripLeadingDotDots(rel))}.js`;
};

const ensureEd25519YaoClientNamedInitExport = (code: string): string => {
  const exportLinePattern = /export \{([^}]+)\};/;
  const exportLineMatch = code.match(exportLinePattern);
  if (!exportLineMatch) return code;
  const exportedBindings = exportLineMatch[1]
    .split(',')
    .map((binding) => binding.trim())
    .filter(Boolean);
  if (!exportedBindings.includes('__wbg_init as default')) return code;
  if (exportedBindings.includes('__wbg_init')) return code;
  return code.replace(
    exportLinePattern,
    `export { ${['__wbg_init', ...exportedBindings].join(', ')} };`,
  );
};

// Lightweight define plugin to replace process.env.NODE_ENV with 'production' for
// browser/embedded bundles so React and others use prod paths and treeshake well.
const defineNodeEnvPlugin = {
  name: 'define-node-env',
  transform(code: string) {
    if (code && code.includes('process.env.NODE_ENV')) {
      return {
        code: code.replace(/process\.env\.NODE_ENV/g, '"production"'),
        map: null as any,
      };
    }
    return null as any;
  },
};

// Toggle production transforms based on environment
const isProd = process.env.NODE_ENV === 'production';
const prodPlugins = isProd ? [defineNodeEnvPlugin] : [];

const external = [
  '/sdk/voiceid/host.js',
  // React dependencies
  'react',
  'react-dom',
  'react/jsx-runtime',
  /^preact(?:\/.*)?$/,

  // All @near-js packages
  /@near-js\/.*/,

  // Node.js native modules used by package tooling helpers
  'fs',
  'path',
  'url',
  'module',
  'crypto',
  'util',
  /^node:.*/,

  // Package dependencies (and the optional jsqr peer) that the application's bundler resolves
  'bs58',
  'qrcode',
  'jsqr',
  'idb',
  'voice-glow',
  // The connectors are a peer package; the hosted auth menu offers them as wallet alternatives.
  '@seams/wallet-connect/client',

  // WASM modules - externalize so bundlers handle them correctly
  /\.wasm$/,
  /\.css$/,
];

// The model engine of `@seams/voice-capture` (ONNX Runtime Web). The phrase card of a spoken
// request is a chunk of the Wallet, but the engine is not: the Wallet host serves it from the
// VoiceID asset folder, beside the speech model and the engine's WASM file.
export const VOICE_MODEL_ENGINE = 'onnxruntime-web/wasm';
const VOICE_MODEL_ENGINE_URL = '/sdk/voiceid/ort.wasm.bundle.min.js';

// Embedded bundles are loaded directly in the browser (no bundler/import maps),
// so do not externalize dependencies. Bundle everything needed.
const embeddedExternal: (string | RegExp)[] = ['/sdk/voiceid/host.js', VOICE_MODEL_ENGINE];

const aliasConfig = {
  '@build-paths': path.resolve(SDK_ROOT_ABS, 'build-paths.ts'),
  '@/core/runtime': path.resolve(SDK_ROOT_ABS, 'src/core/runtime'),
  '@/core/runtime/*': path.resolve(SDK_ROOT_ABS, 'src/core/runtime/*'),
  '@/*': path.resolve(SDK_ROOT_ABS, 'src/*'),
  '@protocol/*': path.resolve(SDK_ROOT_ABS, 'src/protocol/*'),
  '@shared/*': path.resolve(SDK_ROOT_ABS, '../shared-ts/src/*'),
};

type WalletStaticAssetFile = (typeof WALLET_STATIC_ASSET_FILES)[number];

const walletStaticAssetSourcePath = (fileName: WalletStaticAssetFile): string =>
  path.join(WALLET_STATIC_ASSETS_ROOT_ABS, fileName);

const copyWalletStaticAsset = (sdkDir: string, fileName: WalletStaticAssetFile): void => {
  fs.copyFileSync(walletStaticAssetSourcePath(fileName), path.join(sdkDir, fileName));
};

const copyWalletStaticAssets = (sdkDir: string): void => {
  for (const fileName of WALLET_STATIC_ASSET_FILES) {
    copyWalletStaticAsset(sdkDir, fileName);
  }
};

const SEAMS_UI_SURFACE_SELECTORS = ['.seams-wallet-ui'] as const;

const emitSeamsThemeAliases = (vars: any, indent = '  '): string[] => [
  `${indent}--seams-colors-textPrimary: ${vars.textPrimary};`,
  `${indent}--seams-colors-textSecondary: ${vars.textSecondary};`,
  `${indent}--seams-colors-textMuted: ${vars.textMuted};`,
  `${indent}--seams-colors-textButton: ${vars.textButton};`,
  `${indent}--seams-colors-colorBackground: ${vars.colorBackground};`,
  `${indent}--seams-colors-surface: ${vars.surface};`,
  `${indent}--seams-colors-surface2: ${vars.surface2};`,
  `${indent}--seams-colors-txDetailsBackground: ${vars.txDetailsBackground};`,
  `${indent}--seams-colors-surface3: ${vars.surface3};`,
  `${indent}--seams-colors-surface4: ${vars.surface4};`,
  `${indent}--seams-colors-primary: ${vars.primary};`,
  `${indent}--seams-colors-primaryHover: ${vars.primaryHover};`,
  `${indent}--seams-colors-secondary: ${vars.secondary};`,
  `${indent}--seams-colors-secondaryHover: ${vars.secondaryHover};`,
  `${indent}--seams-colors-accent: ${vars.accent};`,
  `${indent}--seams-colors-buttonBackground: ${vars.buttonBackground};`,
  `${indent}--seams-colors-buttonHoverBackground: ${vars.buttonHoverBackground};`,
  `${indent}--seams-colors-hover: ${vars.hover};`,
  `${indent}--seams-colors-active: ${vars.active};`,
  `${indent}--seams-colors-focus: ${vars.focus};`,
  `${indent}--seams-colors-success: ${vars.success};`,
  `${indent}--seams-colors-warning: ${vars.warning};`,
  `${indent}--seams-colors-error: ${vars.error};`,
  `${indent}--seams-colors-info: ${vars.info};`,
  `${indent}--seams-colors-borderPrimary: ${vars.borderPrimary};`,
  `${indent}--seams-colors-borderSecondary: ${vars.borderSecondary};`,
  `${indent}--seams-colors-borderHover: ${vars.borderHover};`,
  `${indent}--seams-colors-gradientPrimary: ${vars.gradientPrimary};`,
  `${indent}--seams-colors-gradientSecondary: ${vars.gradientSecondary};`,
  `${indent}--seams-colors-gradientTertiary: ${vars.gradientTertiary};`,
  `${indent}--seams-colors-highlightReceiverId: ${vars.highlightReceiverId};`,
  `${indent}--seams-colors-highlightMethodName: ${vars.highlightMethodName};`,
  `${indent}--seams-colors-highlightAmount: ${vars.highlightAmount};`,
];

const buildWalletThemeCss = async (sdkRoot: string): Promise<string> => {
  const palettePath = path.join(sdkRoot, 'src/theme/palette.json');
  const paletteRaw = fs.readFileSync(palettePath, 'utf-8');
  const palette = JSON.parse(paletteRaw) as any;

  const baseStylesPath = path.join(sdkRoot, 'src/theme/base-styles.js');
  const base = await import(pathToFileURL(baseStylesPath).href);
  const { createThemeTokens } = base as any;
  const { DARK_THEME: darkVars, LIGHT_THEME: lightVars } = createThemeTokens(palette);

  const surfaceSelector = SEAMS_UI_SURFACE_SELECTORS.join(',\n');
  const lines: string[] = [];

  lines.push(
    '/* Generated from src/theme/palette.json + src/theme/base-styles.js. Do not edit by hand. */',
  );
  lines.push(`${surfaceSelector} {`);
  lines.push(`  --seams-modal__btn__focus-outline-color: ${darkVars?.focus || '#3b82f6'};`);
  lines.push(
    '  --seams-tree__file-content__scrollbar-track__background: rgba(255, 255, 255, 0.06);',
  );
  lines.push(
    '  --seams-tree__file-content__scrollbar-thumb__background: rgba(255, 255, 255, 0.22);',
  );

  const pushScale = (name: string, scale: Record<string, string>) => {
    Object.keys(scale || {}).forEach((k) => {
      lines.push(`  --seams-${name}${k}: ${scale[k]};`);
    });
  };

  pushScale('grey', palette.grey || {});
  pushScale('slate', palette.slate || {});

  const exclude = new Set(['grey', 'slate', 'gradients', 'tokens', 'themes']);
  Object.keys(palette)
    .filter((k) => !exclude.has(k))
    .forEach((fam) => {
      if (palette[fam] && typeof palette[fam] === 'object') pushScale(fam, palette[fam]);
    });

  Object.keys(palette.gradients || {}).forEach((name) => {
    lines.push(`  --seams-gradient-${name}: ${palette.gradients[name]};`);
  });

  lines.push('');
  lines.push('  /* Default token aliases (dark) for UI surfaces */');
  lines.push(...emitSeamsThemeAliases(darkVars));
  lines.push('}');

  lines.push('');
  lines.push(':root {');
  lines.push(...emitSeamsThemeAliases(darkVars, '  '));
  lines.push('}');
  lines.push('');
  lines.push(':root[data-seams-theme="light"] {');
  lines.push(...emitSeamsThemeAliases(lightVars, '  '));
  lines.push('}');

  const themedSelLight = SEAMS_UI_SURFACE_SELECTORS.map((s) => {
    if (s === '.seams-wallet-ui') {
      return `${s}[data-theme="light"],\n:root[data-seams-theme="light"] ${s}:not([data-theme="dark"])`;
    }
    return `:root[data-seams-theme="light"] ${s}`;
  }).join(',\n');

  lines.push('');
  lines.push(`${themedSelLight} {`);
  lines.push(...emitSeamsThemeAliases(lightVars, '  '));
  lines.push('}');

  return `${lines.join('\n')}\n`;
};

const buildPreactConfirmationCss = (sdkRoot: string): string => {
  const preactRoot = path.join(sdkRoot, 'src/core/signingEngine/uiConfirm/ui/preact');
  return `${PREACT_CONFIRMATION_CSS_FILES.map((fileName) => {
    const source = path.join(preactRoot, fileName);
    return `/* ${fileName} */\n${fs.readFileSync(source, 'utf-8')}`;
  }).join('\n')}\n`;
};

// Drops comments and the whitespace CSS does not need. Every selector, at-rule and value
// keeps its tokens: strings, url() and escapes are copied as written, a run of whitespace
// becomes one space, and that space goes only at the edges of a prelude or a value.
const stripCssCommentsAndWhitespace = (css: string): string => {
  let out = '';
  let segment = '';
  let pendingSpace = false;
  let pendingSemicolon = false;
  let parenDepth = 0;
  let valueStart = -1;
  const append = (text: string): void => {
    if (pendingSpace && segment) segment += ' ';
    pendingSpace = false;
    segment += text;
  };
  const endSegment = (): void => {
    if (valueStart >= 0) {
      const name = segment.slice(0, valueStart).trimEnd();
      segment = `${name}:${segment.slice(valueStart + 1).trimStart()}`;
    }
    if (segment && pendingSemicolon) out += ';';
    if (segment) pendingSemicolon = false;
    out += segment;
    segment = '';
    pendingSpace = false;
    parenDepth = 0;
    valueStart = -1;
  };
  for (let i = 0; i < css.length; i += 1) {
    const char = css[i];
    const atTokenStart = pendingSpace || !/[\w-]$/.test(segment);
    if (char === '/' && css[i + 1] === '*') {
      const end = css.indexOf('*/', i + 2);
      const next = end < 0 ? css.length : end + 2;
      // A comment with no whitespace on either side is all that separates two tokens.
      if (!pendingSpace && segment && next < css.length && !/[\s{};]/.test(css[next])) {
        append('/**/');
      }
      i = next - 1;
    } else if (/\s/.test(char)) {
      pendingSpace = true;
    } else if (char === '"' || char === "'") {
      let end = i + 1;
      while (end < css.length && css[end] !== char) end += css[end] === '\\' ? 2 : 1;
      append(css.slice(i, end + 1));
      i = end;
    } else if (char === '\\') {
      append(css.slice(i, i + 2));
      i += 1;
    } else if (atTokenStart && /^url\(\s*[^\s"')]/i.test(css.slice(i, i + 16))) {
      const end = css.indexOf(')', i);
      append(css.slice(i, end < 0 ? css.length : end + 1));
      i = end < 0 ? css.length : end;
    } else if (parenDepth === 0 && char === '{') {
      valueStart = -1;
      endSegment();
      out += '{';
    } else if (parenDepth === 0 && char === ';') {
      const hadStatement = segment !== '';
      endSegment();
      if (hadStatement) pendingSemicolon = true;
    } else if (parenDepth === 0 && char === '}') {
      endSegment();
      pendingSemicolon = false;
      out += '}';
    } else {
      if (char === '(') parenDepth += 1;
      if (char === ')' && parenDepth > 0) parenDepth -= 1;
      append(char);
      if (char === ':' && parenDepth === 0 && valueStart < 0 && !segment.startsWith('@')) {
        valueStart = segment.length - 1;
      }
    }
  }
  endSegment();
  return pendingSemicolon ? `${out};` : out;
};

const buildWalletUiCss = async (sdkRoot: string): Promise<string> => {
  const read = (relativePath: string): string =>
    fs.readFileSync(path.join(sdkRoot, relativePath), 'utf-8');
  const walletThemeCss = await buildWalletThemeCss(sdkRoot);
  const confirmationCss = buildPreactConfirmationCss(sdkRoot);
  const sections = [
    ['wallet-service.css', read('src/static/wallet-assets/wallet-service.css')],
    ['wallet-theme-tokens', walletThemeCss],
    ['auth-menu-surface', read('src/SeamsWeb/walletIframe/host/ui/auth-menu/auth-menu.css')],
    ['auth-menu-view', read('src/SeamsWeb/walletIframe/host/ui/auth-menu/menu-view.css')],
    ['confirmation-surfaces', confirmationCss],
    [
      'recovery-backup-surface',
      read('src/core/signingEngine/uiConfirm/ui/preact/recovery-code-backup.css'),
    ],
    ['copy-controls', read('src/core/signingEngine/uiConfirm/ui/preact/copy-icon.css')],
  ];
  return stripCssCommentsAndWhitespace(
    `${sections.map(([name, css]) => `/* ${name} */\n${css}`).join('\n')}\n`,
  );
};

const emitWalletServiceStaticAssets = async (sdkRoot = process.cwd()): Promise<void> => {
  const sdkDir = path.join(sdkRoot, `${BUILD_PATHS.BUILD.ESM}/sdk`);
  fs.mkdirSync(sdkDir, { recursive: true });

  copyWalletStaticAssets(sdkDir);
  fs.writeFileSync(path.join(sdkDir, 'wallet-ui.css'), await buildWalletUiCss(sdkRoot), 'utf-8');
  console.log('✅ Emitted /sdk wallet-shims.js, wallet-service.css, and wallet-ui.css');
};

const emitWalletServiceStaticPlugin = {
  name: 'emit-wallet-service-static',
  async generateBundle() {
    await emitWalletServiceStaticAssets();
  },
};

// The wallet iframe host must stay React-free. Its chunks are minified and carry no
// module markers, so the check runs here, where each chunk's module list is known.
const WALLET_IFRAME_HOST_FORBIDDEN_MODULE_PATTERNS = [
  /(?:^|\/)src\/react(?:\/|$)/i,
  /(?:^|\/)node_modules\/(?:react|react-dom|lucide-react)(?:\/|$)/i,
];

const assertWalletIframeHostReactFreePlugin = {
  name: 'assert-wallet-iframe-host-react-free',
  generateBundle(_options: unknown, bundle: Record<string, any>) {
    const offenders: string[] = [];
    for (const output of Object.values(bundle)) {
      if (output.type !== 'chunk') continue;
      for (const moduleId of output.moduleIds as string[]) {
        const modulePath = toPosixPath(path.relative(SDK_ROOT_ABS, moduleId));
        if (
          WALLET_IFRAME_HOST_FORBIDDEN_MODULE_PATTERNS.some((pattern) => pattern.test(modulePath))
        ) {
          offenders.push(`${output.fileName} bundles ${modulePath}`);
        }
      }
    }
    if (offenders.length > 0) {
      throw new Error(`Wallet iframe host bundles React modules:\n  ${offenders.join('\n  ')}`);
    }
  },
};

const collectCssFiles = (dir: string, files: string[] = []): string[] => {
  if (!fs.existsSync(dir)) return files;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectCssFiles(fullPath, files);
      continue;
    }
    if (entry.isFile() && fullPath.endsWith('.css')) files.push(fullPath);
  }
  return files;
};

const CSS_IMPORT_LINE_PATTERN = /^\s*@import\s+['"]([^'"]+)['"];\s*$/;

const inlineCssImportLine = (line: string, currentFilePath: string, seen: Set<string>): string => {
  const match = line.match(CSS_IMPORT_LINE_PATTERN);
  if (!match) return line;
  const child = path.resolve(path.dirname(currentFilePath), match[1]);
  return inlineCssImports(child, seen);
};

const inlineCssImports = (filePath: string, seen = new Set<string>()): string => {
  const normalized = path.resolve(filePath);
  if (seen.has(normalized)) return '';
  seen.add(normalized);
  const source = fs.readFileSync(normalized, 'utf-8');
  const lines = source.split(/\r?\n/);
  const inlinedLines: string[] = [];
  for (const line of lines) {
    inlinedLines.push(inlineCssImportLine(line, normalized, seen));
  }
  return inlinedLines.join('\n');
};

const emitReactCssAssets = (sdkRoot = process.cwd()): void => {
  const srcReactRoot = path.join(sdkRoot, 'src/react');
  const destReactRoot = path.join(sdkRoot, `${BUILD_PATHS.BUILD.ESM}/react`);
  for (const src of collectCssFiles(srcReactRoot)) {
    const dest = path.join(destReactRoot, path.relative(srcReactRoot, src));
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.copyFileSync(src, dest);
  }
  const stylesOut = path.join(destReactRoot, 'styles/styles.css');
  fs.mkdirSync(path.dirname(stylesOut), { recursive: true });
  fs.writeFileSync(stylesOut, inlineCssImports(path.join(srcReactRoot, 'styles.css')), 'utf-8');
};

const emitReactCssAssetsPlugin = {
  name: 'emit-react-css-assets',
  generateBundle() {
    emitReactCssAssets();
  },
};

const copyWasmAsset = (source: string, destination: string, label: string): void => {
  if (!fs.existsSync(source)) {
    throw new Error(`Missing WASM source at ${source}`);
  }
  fs.mkdirSync(path.dirname(destination), { recursive: true });
  fs.copyFileSync(source, destination);
  console.log(label);
};

const configs = [
  // ESM build
  {
    input: [
      'src/client.ts',
      'src/server.ts',
      'src/voiceid.ts',
      'src/SeamsWeb/index.ts',
      // Treat this as an entry so Rolldown doesn't tree-shake its re-exported WASM enums.
      // Tests (and some internal tools) import `core/types/signer-worker` directly.
      'src/core/types/signer-worker.ts',
      // Keep active IndexedDB repository internals as stable deep-import entries for tests/tools.
      'src/core/indexedDB/index.ts',
      'src/core/accountData/near/keyMaterial.ts',
      'src/core/indexedDB/seamsWalletDB/repositories.ts',
      // Keep recovery continuity internals stable for focused browser tests.
      'src/SeamsWeb/operations/authMethods/passkey/localPasskeyProjection.ts',
      'src/SeamsWeb/operations/recovery/walletRecovery.ts',
      // Only the iframe host bundles reach the recovery-code dialog; its browser test
      // imports it and its lazy surface module by path.
      'src/SeamsWeb/operations/recovery/walletRecoveryCodeBackup.ts',
      // Keep Email OTP device-local escrow store as a stable deep import for worker wiring/tests.
      // Keep sealed signing-session persistence stable for worker wiring/tests.
      'src/core/signingEngine/session/persistence/sealedSessionStore.ts',
      // Keep worker-facing WASM wrapper exports stable for deep imports used by tests/tools.
      'src/core/signingEngine/chains/evm/evmCryptoWasm.ts',
      // Keep compact wallet-iframe surface modules stable for deep imports used by tests/tools.
      'src/SeamsWeb/walletIframe/client/surface/geometry.ts',
      'src/SeamsWeb/walletIframe/host/surface-measurement-reporter.ts',
      'src/SeamsWeb/walletIframe/host/ui/auth-menu/mountAuthMenuSurface.tsx',
      'src/core/signingEngine/uiConfirm/ui/preact/PasskeyHaloLoading.tsx',
      'src/core/signingEngine/uiConfirm/ui/preact/TransactionTree.tsx',
      'src/core/signingEngine/uiConfirm/ui/preact/ConfirmContent.tsx',
      'src/core/signingEngine/uiConfirm/ui/preact/ConfirmHeader.tsx',
      'src/core/signingEngine/uiConfirm/ui/preact/PasskeyRegistrationContent.tsx',
      'src/core/signingEngine/uiConfirm/ui/preact/EmailOtpContent.tsx',
      'src/core/signingEngine/uiConfirm/ui/preact/ConfirmationContent.tsx',
      'src/core/signingEngine/uiConfirm/ui/preact/ConfirmationModal.tsx',
      'src/core/signingEngine/uiConfirm/ui/preact/ConfirmationDrawer.tsx',
      'src/core/signingEngine/uiConfirm/ui/preact/mountConfirmationSurface.tsx',
      'src/core/signingEngine/uiConfirm/ui/export-viewer-host.ts',
      'src/core/signingEngine/uiConfirm/ui/preact/mountExportPrivateKeySurface.tsx',
      // The display tree, its ABI enrichment and the surface resize choreographer are
      // reached only through type imports and the lazy confirmation bundle; showcases
      // import them by path. As entries they keep every export.
      'src/core/signingEngine/uiConfirm/ui/transaction-display/tree.ts',
      'src/core/signingEngine/uiConfirm/ui/transaction-display/abi/enrichDisplayModelWithAbi.ts',
      'src/core/signingEngine/uiConfirm/ui/confirm-surface-resize.ts',
      // React entries share this module tree, so an app that imports both
      // `@seams/mpc-wallet/client` and `@seams/mpc-wallet/react` loads each SDK module once.
      'src/react/index.ts',
      'src/react/components/AccountMenuButton/index.tsx',
      'src/react/context/SeamsWebProvider.tsx',
      // Browser tests import these modules by path, so they stay in dist even when the
      // `/react` re-exports are flattened.
      'src/react/components/HostedSeamsAuthMenu/public.ts',
    ],
    output: {
      dir: BUILD_PATHS.BUILD.ESM,
      format: 'esm',
      preserveModules: true,
      preserveModulesRoot: CLIENT_SRC_ROOT_ABS,
      entryFileNames: (chunk) => {
        if (!chunk.facadeModuleId) return `${chunk.name}.js`;
        return preservedModuleOut({
          facadeModuleId: chunk.facadeModuleId,
          rootAbs: CLIENT_SRC_ROOT_ABS,
        });
      },
      chunkFileNames: (chunk) => {
        if (!chunk.facadeModuleId) return `${chunk.name}.js`;
        return preservedModuleOut({
          facadeModuleId: chunk.facadeModuleId,
          rootAbs: CLIENT_SRC_ROOT_ABS,
        });
      },
      sourcemap: true,
    },
    external,
    resolve: {
      alias: aliasConfig,
    },
    plugins: [emitReactCssAssetsPlugin],
  },
  // Shared utils needed in-browser by some test harnesses (served under `/sdk/esm/*`).
  {
    input: '../shared-ts/src/utils/base64.ts',
    output: {
      dir: BUILD_PATHS.BUILD.ESM,
      format: 'esm',
      entryFileNames: 'utils/base64.js',
      sourcemap: true,
    },
    external,
    resolve: {
      alias: aliasConfig,
    },
  },
  // WASM Signer Worker build for server usage - includes WASM binary
  {
    input: '../../wasm/near_signer/pkg/wasm_signer_worker.js',
    output: {
      dir: BUILD_PATHS.BUILD.ESM,
      format: 'esm',
      entryFileNames: 'wasm/near_signer/pkg/wasm_signer_worker.js',
    },
    plugins: [
      {
        name: 'emit-near-signer-wasm',
        generateBundle() {
          try {
            const source = fs.readFileSync(
              path.join(SDK_ROOT_ABS, '../../wasm/near_signer/pkg/wasm_signer_worker_bg.wasm'),
            );
            (this as any).emitFile({
              type: 'asset',
              fileName: 'wasm/near_signer/pkg/wasm_signer_worker_bg.wasm',
              source,
            });
            console.log('✅ Emitted dist/esm/wasm/near_signer/pkg/wasm_signer_worker_bg.wasm');
            (this as any).emitFile({
              type: 'asset',
              fileName: NEAR_SIGNER_WASM_DTS_OUT,
              source: fs.readFileSync(NEAR_SIGNER_WASM_DTS_ABS),
            });
            console.log('✅ Emitted dist/esm/wasm/near_signer/pkg/wasm_signer_worker.d.ts');
          } catch (error) {
            console.error('❌ Failed to copy signer WASM asset:', error);
            throw error;
          }
        },
      },
    ],
  },
  {
    input: '../../crates/router-ab-ed25519-yao-client/pkg/router_ab_ed25519_yao_client.js',
    output: {
      dir: BUILD_PATHS.BUILD.ESM,
      format: 'esm',
      entryFileNames: 'wasm/router_ab_ed25519_yao_client/pkg/router_ab_ed25519_yao_client.js',
    },
    plugins: [
      {
        name: 'emit-ed25519-yao-client-wasm',
        generateBundle(_options, bundle) {
          for (const output of Object.values(bundle)) {
            if (output.type !== 'chunk' || output.fileName !== ED25519_YAO_CLIENT_WASM_JS_OUT) {
              continue;
            }
            output.code = ensureEd25519YaoClientNamedInitExport(output.code);
          }
          const source = fs.readFileSync(
            path.join(
              SDK_ROOT_ABS,
              '../../crates/router-ab-ed25519-yao-client/pkg/router_ab_ed25519_yao_client_bg.wasm',
            ),
          );
          (this as any).emitFile({
            type: 'asset',
            fileName: 'wasm/router_ab_ed25519_yao_client/pkg/router_ab_ed25519_yao_client_bg.wasm',
            source,
          });
          (this as any).emitFile({
            type: 'asset',
            fileName: ED25519_YAO_CLIENT_WASM_DTS_OUT,
            source: fs.readFileSync(ED25519_YAO_CLIENT_WASM_DTS_ABS),
          });
          console.log('✅ Emitted Ed25519 Yao Client WASM asset');
          console.log('✅ Emitted Ed25519 Yao Client declaration');
        },
      },
    ],
  },
  {
    input: '../../wasm/router_ab_ecdsa_client/pkg/router_ab_ecdsa_client.js',
    output: {
      dir: BUILD_PATHS.BUILD.ESM,
      format: 'esm',
      entryFileNames: 'wasm/router_ab_ecdsa_client/pkg/router_ab_ecdsa_client.js',
    },
    plugins: [
      {
        name: 'emit-router-ab-ecdsa-derivation-client-wasm',
        generateBundle(_options, bundle) {
          for (const output of Object.values(bundle)) {
            if (output.type !== 'chunk' || output.fileName !== ECDSA_CLIENT_WASM_JS_OUT) {
              continue;
            }
          }
          try {
            const source = fs.readFileSync(
              path.join(
                SDK_ROOT_ABS,
                '../../wasm/router_ab_ecdsa_client/pkg/router_ab_ecdsa_client_bg.wasm',
              ),
            );
            (this as any).emitFile({
              type: 'asset',
              fileName: 'wasm/router_ab_ecdsa_client/pkg/router_ab_ecdsa_client_bg.wasm',
              source,
            });
            (this as any).emitFile({
              type: 'asset',
              fileName: ECDSA_CLIENT_WASM_DTS_OUT,
              source: fs.readFileSync(ECDSA_CLIENT_WASM_DTS_ABS),
            });
            console.log(
              '✅ Emitted dist/esm/wasm/router_ab_ecdsa_client/pkg/router_ab_ecdsa_client_bg.wasm',
            );
            console.log('✅ Emitted ECDSA client declaration');
          } catch (error) {
            console.error('❌ Failed to copy ECDSA client signer WASM asset:', error);
            throw error;
          }
        },
      },
    ],
  },
  // Confirm UI helpers and elements bundle for iframe usage
  // Build from confirm-ui.ts (container-agnostic); keep output filename stable
  {
    input: 'src/core/signingEngine/uiConfirm/ui/confirm-ui.ts',
    output: {
      dir: BUILD_PATHS.BUILD.ESM,
      format: 'esm',
      entryFileNames: 'sdk/tx-confirm-ui.js',
      chunkFileNames: 'sdk/[name]-[hash].js',
    },
    external: embeddedExternal,
    resolve: {
      alias: aliasConfig,
    },
    // Minification is controlled via CLI flags; no config option in current Rolldown types
    plugins: prodPlugins,
  },
  // Wallet iframe host bundles
  {
    input: {
      'wallet-iframe-host-runtime': 'src/SeamsWeb/walletIframe/host/index.ts',
      'wallet-iframe-host-near': 'src/SeamsWeb/walletIframe/host/entry-near.ts',
      'wallet-iframe-host-ecdsa': 'src/SeamsWeb/walletIframe/host/entry-ecdsa.ts',
      'wallet-iframe-host-full': 'src/SeamsWeb/walletIframe/host/entry-full.ts',
      'voiceid-host': 'src/voiceid-host.ts',
    },
    output: {
      dir: BUILD_PATHS.BUILD.ESM,
      format: 'esm',
      entryFileNames: 'sdk/[name].js',
      chunkFileNames: 'sdk/[name]-[hash].js',
      minify: true,
      paths: { [VOICE_MODEL_ENGINE]: VOICE_MODEL_ENGINE_URL },
    },
    external: embeddedExternal,
    resolve: {
      alias: {
        ...aliasConfig,
        'react/jsx-runtime': 'preact/jsx-runtime',
        react: 'preact/compat',
      },
    },
    plugins: [...prodPlugins, assertWalletIframeHostReactFreePlugin, emitWalletServiceStaticPlugin],
  },
  // Wallet-service HTML builder, read by scripts/build/emit-static-wallet-assets.mjs.
  {
    input: 'src/plugins/plugin-utils.ts',
    output: {
      dir: BUILD_PATHS.BUILD.ESM,
      format: 'esm',
      preserveModules: true,
      preserveModulesRoot: CLIENT_PLUGINS_ROOT_ABS,
      entryFileNames: 'plugins/[name].js',
      chunkFileNames: 'plugins/[name].js',
      sourcemap: true,
    },
    external,
    resolve: {
      alias: aliasConfig,
    },
  },
] satisfies import('rolldown').RolldownOptions[];

export default configs;
