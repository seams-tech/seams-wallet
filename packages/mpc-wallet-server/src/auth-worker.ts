// The Auth Worker of an operator. Its database is `migrations/d1-auth` of this package.
export { default } from '../../host/src/auth-worker';
export {
  createAuthWorker,
  type AuthWorkerEnv,
  type AuthWorkerOverrides,
} from '../../host/src/authWorkerEnv';
export { copyWalletMethodsToAuth } from '../../host/src/migration/copyWalletMethodsToAuth';
export { generateTokenSigningJwk } from '../../auth/src/proofs/tokens';
