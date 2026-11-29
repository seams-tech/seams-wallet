import { publishedPackageBuild } from '../../scripts/published-package-build';

// The stage dialog and the frame transport, which each browser package bundles.
const FRAME_KIT = 'frame-kit/src';
// The wire of the account frame. Its parsers need the pure checks of an audience and a challenge.
const CLIENT = ['auth/src/client', 'auth/src/shared', 'auth/src/proofs', FRAME_KIT];

// Auth depends on nothing from Seams. The Auth Worker and the account frame are not paths of the
// package: the services package builds them from this folder.
export default publishedPackageBuild({
  name: '@seams/auth',
  folder: 'auth',
  paths: {
    client: CLIENT,
    react: ['auth/src/react', ...CLIENT],
    server: ['auth/src/server', 'auth/src/proofs', 'auth/src/worker'],
  },
  sharedHelpers: [
    'utils/base64.ts',
    'utils/digests.ts',
    'utils/exactKeys.ts',
    'utils/normalize.ts',
    'utils/secureRandomId.ts',
    'utils/validation.ts',
  ],
  external: ['react'],
});
