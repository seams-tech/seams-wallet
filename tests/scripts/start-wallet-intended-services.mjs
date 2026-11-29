#!/usr/bin/env node

import { spawn, spawnSync } from 'node:child_process';
import http from 'node:http';
import https from 'node:https';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { mkdtemp, readFile } from 'node:fs/promises';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const appOrigin = process.env.SEAMS_INTENDED_APP_URL || 'http://localhost:4201';
const walletOrigin = process.env.SEAMS_INTENDED_WALLET_ORIGIN || 'http://localhost:4202';
const gatewayUrl = process.env.SEAMS_INTENDED_ROUTER_URL || 'http://127.0.0.1:4100';
const authUrl = process.env.SEAMS_INTENDED_AUTH_URL || 'http://localhost:4210';
const withAuthWorker = process.env.SEAMS_CONFORMANCE_DRIVER === 'auth';
const runtimeRoot =
  process.env.SEAMS_INTENDED_ROUTER_AB_ROOT ||
  path.join(tmpdir(), `${path.basename(repoRoot)}-wallet-intended`);
const walletDistRoot =
  process.env.SEAMS_INTENDED_WALLET_DIST_ROOT || path.join(repoRoot, 'packages', 'mpc-wallet', 'dist');
const productionApp = process.env.SEAMS_INTENDED_PRODUCTION === '1';
const externalGateway = parseExternalGatewayMode();
const children = [];
let stopping = false;

await main().catch(handleFatalError);

async function main() {
  installSignalHandlers();
  if (externalGateway) assertHostedBenchmarkTarget();
  if (process.env.SEAMS_INTENDED_SKIP_BUILD !== '1') buildWalletRuntime();
  const composedRoot = await mkdtemp(path.join(tmpdir(), 'seams-intended-wallet-assets-'));
  const walletPublicDirectory = await (
    await walletAssetComposer()
  )({
    walletPublicDirectory: path.join(walletDistRoot, 'public'),
    outputDirectory: path.join(composedRoot, 'public'),
  });
  const authWorker = withAuthWorker
    ? await (await import('./intended-auth-worker.mjs')).prepareIntendedAuthWorker(authUrl)
    : null;
  if (!externalGateway) startWalletSystem(authWorker?.gatewayVariables);
  await authWorker?.start({
    appOrigin,
    walletOrigin,
    orgId: 'org_local_wallet',
    projectId: 'local-smoke-project',
    environmentId: 'local-smoke-project:dev',
    publishableKey: 'pk_local',
    gatewayUrl,
    gatewayStateRoot: path.join(runtimeRoot, '.local/cloudflare-state/wallet-gateway'),
    accountDirectory: path.join(walletPublicDirectory, 'account'),
  });
  await waitForHttp(
    `${gatewayUrl}/readyz`,
    180_000,
    externalGateway ? requiredBenchmarkEnvironment('SEAMS_INTENDED_BENCHMARK_ACCESS_TOKEN') : null,
  );
  startIntendedApp('app', appOrigin, 'app', walletPublicDirectory);
  startIntendedApp('wallet-host', walletOrigin, 'wallet-host', walletPublicDirectory);
  await waitForHttp(`${appOrigin}/__intended-e2e`, 120_000);
  await waitForHttp(`${walletOrigin}/wallet-service`, 120_000);
  console.log('[wallet-intended] Wallet Gateway and test origins are ready');
  await waitUntilStopped();
}

function buildWalletRuntime() {
  runRequired('Wallet Connect build', 'pnpm', ['-C', 'packages/wallet-connect', 'build']);
  runRequired(
    'Wallet SDK build',
    'pnpm',
    ['-C', 'packages/mpc-wallet', 'run', productionApp ? 'build:prod' : 'build:sdk-full'],
    process.env,
  );
  runRequired('VoiceID package build', 'pnpm', ['-C', 'packages/voiceid', 'build']);
  if (externalGateway) return;
  for (const role of [
    'signing-worker',
    'deriver-a',
    'deriver-b',
    'router',
    'tenant-root-control-plane',
  ]) {
    runRequired(`${role} Worker build`, 'pnpm', [
      '-C',
      'crates/router-ab-cloudflare',
      'run',
      `build:${role}`,
    ]);
  }
  // The server build copies build/local-tools into its Cloudflare runtime, so build them first.
  runRequired('Wallet local initializer build', 'pnpm', ['run', 'build:local-tools']);
  runRequired('Wallet server build', 'pnpm', ['-C', 'packages/mpc-wallet-server', 'run', 'build']);
}

/**
 * The test host serves Wallet and VoiceID. Speak-to-Sign is a part of the Wallet. The composer
 * is the one that `@seams/host/voiceid` publishes, read from the VoiceID build.
 */
async function walletAssetComposer() {
  const { composeVoiceIdWalletAssets } = await import('@seams-internal/voiceid/hosting');
  return composeVoiceIdWalletAssets;
}

function startWalletSystem(variables = {}) {
  const child = spawn(
    process.execPath,
    [
      path.join(repoRoot, 'crates/router-ab-cloudflare/scripts/start-local-wallet-system.mjs'),
      '--root',
      runtimeRoot,
      '--app-origin',
      appOrigin,
      '--wallet-origin',
      walletOrigin,
    ],
    {
      ...childOptions({ ...process.env, ...variables }),
      cwd: path.join(repoRoot, 'crates/router-ab-cloudflare'),
    },
  );
  trackChild('Wallet system', child);
}

function startIntendedApp(label, origin, cacheName, walletPublicDirectory) {
  const url = new URL(origin);
  // Node readiness probes and Chromium must reach the same loopback listener.
  const listenHost = url.hostname === 'localhost' ? '127.0.0.1' : url.hostname;
  const configuredCacheRoot =
    process.env.SEAMS_INTENDED_TEST_APP_VITE_CACHE_DIR ||
    path.join(runtimeRoot, '.runtime', 'vite-app');
  const environment = {
    ...process.env,
    VITE_CACHE_DIR:
      cacheName === 'app' ? configuredCacheRoot : `${configuredCacheRoot}-${cacheName}`,
    VITE_RELAYER_URL: gatewayUrl,
    VITE_ROUTER_AB_NORMAL_SIGNING_WORKER_ID: externalGateway
      ? process.env.SEAMS_INTENDED_SIGNING_WORKER_ID
      : 'local-signing-worker',
    VITE_SEAMS_PROJECT_ENVIRONMENT_ID: externalGateway
      ? process.env.SEAMS_INTENDED_PROJECT_ENVIRONMENT_ID
      : 'local-smoke-project:dev',
    VITE_SEAMS_PUBLISHABLE_KEY: externalGateway
      ? process.env.SEAMS_INTENDED_PUBLISHABLE_KEY
      : 'pk_local',
    VITE_SEAMS_WALLET_ASSET_HOST: cacheName === 'wallet-host' ? '1' : '0',
    VITE_SEAMS_WALLET_DIST_ROOT: walletDistRoot,
    VITE_SEAMS_WALLET_PUBLIC_ROOT: walletPublicDirectory,
    VITE_WALLET_ORIGIN: walletOrigin,
  };
  const appOutput = path.join(runtimeRoot, '.runtime', `production-${cacheName}`);
  if (productionApp) {
    const result = spawnSync(
      'pnpm',
      ['-C', 'tests/intended-app', 'exec', 'vite', 'build', '--outDir', appOutput],
      childOptions(environment),
    );
    if (result.status !== 0) throw new Error(`${label} production build failed`);
  }
  const child = spawn(
    'pnpm',
    [
      '-C',
      'tests/intended-app',
      'exec',
      'vite',
      ...(productionApp ? ['preview', '--outDir', appOutput] : []),
      '--host',
      listenHost,
      '--port',
      url.port,
      '--strictPort',
    ],
    childOptions(environment),
  );
  trackChild(label, child);
}

function childOptions(environment) {
  return {
    cwd: repoRoot,
    env: environment,
    stdio: 'inherit',
    detached: process.platform !== 'win32',
  };
}

function trackChild(label, child) {
  children.push(child);
  child.once('exit', handleChildExit.bind(undefined, label));
  child.once('error', handleChildError.bind(undefined, label));
}

function runRequired(label, command, args, environment = process.env) {
  const result = spawnSync(command, args, {
    cwd: repoRoot,
    env: environment,
    stdio: 'inherit',
  });
  if (result.error) throw new Error(`${label} failed to start: ${result.error.message}`);
  if (result.status !== 0) {
    throw new Error(`${label} exited with ${String(result.status ?? 'unknown')}`);
  }
}

async function waitForHttp(url, timeoutMs, accessToken = null) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (stopping) throw new Error('Wallet intended services stopped during startup');
    const status = await requestStatus(url, accessToken);
    if (status !== null && status >= 200 && status < 400) return;
    await delay(250);
  }
  throw new Error(`${url} did not become ready`);
}

function requestStatus(url, accessToken) {
  return new Promise(requestStatusExecutor.bind(undefined, url, accessToken));
}

function requestStatusExecutor(url, accessToken, resolve) {
  const transport = new URL(url).protocol === 'https:' ? https : http;
  const headers = accessToken ? { 'x-r150-benchmark-access': accessToken } : {};
  const request = transport.get(url, { headers }, handleStatusResponse.bind(undefined, resolve));
  request.setTimeout(externalGateway ? 5_000 : 750, handleRequestTimeout.bind(undefined, request));
  request.once('error', resolve.bind(undefined, null));
}

function parseExternalGatewayMode() {
  const value = process.env.SEAMS_INTENDED_EXTERNAL_GATEWAY;
  if (value === undefined || value === '0') return false;
  if (value === '1') return true;
  throw new Error('SEAMS_INTENDED_EXTERNAL_GATEWAY must be 0 or 1');
}

function assertHostedBenchmarkTarget() {
  const arm = requiredBenchmarkEnvironment('SEAMS_INTENDED_BENCHMARK_ARM');
  if (arm !== 'd1' && arm !== 'do') {
    throw new Error('SEAMS_INTENDED_BENCHMARK_ARM must be d1 or do');
  }
  const benchmarkPrefix = `r150-bench-20260925-${arm}`;
  const gatewayUrl = new URL(requiredBenchmarkEnvironment('SEAMS_INTENDED_ROUTER_URL'));
  if (
    gatewayUrl.protocol !== 'https:' ||
    gatewayUrl.hostname.split('.')[0] !== `${benchmarkPrefix}-ingress` ||
    gatewayUrl.pathname !== '/' ||
    gatewayUrl.search !== ''
  ) {
    throw new Error('Hosted benchmark Gateway URL must name the selected arm ingress');
  }
  const region = requiredBenchmarkEnvironment('SEAMS_INTENDED_PROBE_REGION');
  if (!/^[a-z0-9-]+$/u.test(region)) {
    throw new Error('SEAMS_INTENDED_PROBE_REGION must be a lowercase region label');
  }
  const runId = requiredBenchmarkEnvironment('SEAMS_INTENDED_BENCHMARK_RUN_ID');
  if (!/^[a-z0-9-]+$/u.test(runId)) {
    throw new Error('SEAMS_INTENDED_BENCHMARK_RUN_ID must be a lowercase run label');
  }
  const projectEnvironmentId = requiredBenchmarkEnvironment(
    'SEAMS_INTENDED_PROJECT_ENVIRONMENT_ID',
  );
  const signingWorkerId = requiredBenchmarkEnvironment('SEAMS_INTENDED_SIGNING_WORKER_ID');
  if (
    !projectEnvironmentId.startsWith(benchmarkPrefix) ||
    signingWorkerId !== `${benchmarkPrefix}-signing-worker`
  ) {
    throw new Error('Hosted benchmark project and SigningWorker must be isolated R150 resources');
  }
  requiredBenchmarkEnvironment('SEAMS_INTENDED_PUBLISHABLE_KEY');
  if (requiredBenchmarkEnvironment('SEAMS_INTENDED_BENCHMARK_ACCESS_TOKEN').length < 32) {
    throw new Error('Hosted benchmark access token must contain at least 32 characters');
  }
}

function requiredBenchmarkEnvironment(name) {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`${name} is required for hosted benchmarking`);
  return value;
}

function handleStatusResponse(resolve, response) {
  response.resume();
  resolve(response.statusCode ?? null);
}

function handleRequestTimeout(request) {
  request.destroy();
}

function delay(milliseconds) {
  return new Promise(resolveDelay.bind(undefined, milliseconds));
}

function resolveDelay(milliseconds, resolve) {
  setTimeout(resolve, milliseconds);
}

function installSignalHandlers() {
  process.once('SIGINT', handleSigint);
  process.once('SIGTERM', handleSigterm);
}

function handleSigint() {
  shutdown(130);
}

function handleSigterm() {
  shutdown(143);
}

function handleChildExit(label, code, signal) {
  if (stopping) return;
  console.error(`${label} stopped (${signal || String(code ?? 'unknown')})`);
  shutdown(typeof code === 'number' && code > 0 ? code : 1);
}

function handleChildError(label, error) {
  if (stopping) return;
  console.error(`${label} failed: ${error.message}`);
  shutdown(1);
}

function handleFatalError(error) {
  if (stopping) return;
  console.error(error instanceof Error ? error.message : String(error));
  shutdown(1);
}

function waitUntilStopped() {
  return new Promise(() => {});
}

function shutdown(exitCode) {
  if (stopping) return;
  stopping = true;
  for (const child of children) stopChild(child);
  // Allow the Wallet system's four-second cleanup deadline to finish first.
  setTimeout(forceStopChildren.bind(undefined, exitCode), 6_000);
  process.exitCode = exitCode;
}

function stopChild(child) {
  if (!child.pid || child.exitCode !== null) return;
  try {
    if (process.platform === 'win32') child.kill('SIGTERM');
    else process.kill(-child.pid, 'SIGTERM');
  } catch {
    child.kill('SIGTERM');
  }
}

function forceStopChildren(exitCode) {
  for (const child of children) {
    if (!child.pid) continue;
    try {
      if (process.platform === 'win32') child.kill('SIGKILL');
      else process.kill(-child.pid, 'SIGKILL');
    } catch {
      child.kill('SIGKILL');
    }
  }
  process.exit(exitCode);
}
