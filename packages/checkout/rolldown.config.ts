import { publishedPackageBuild } from '../../scripts/published-package-build';

// The stage dialog and the frame transport, which each browser package bundles.
const FRAME_KIT = 'frame-kit/src';

// The checkout has no required Seams dependency, so it bundles nothing of auth or of a wallet
// package. The Worker and the frame document are not paths of the package: the services package
// builds them from this folder.
export default publishedPackageBuild({
  name: '@seams/checkout',
  folder: 'checkout',
  paths: {
    client: ['checkout/src/client', 'checkout/src/shared', FRAME_KIT],
    react: ['checkout/src/react', 'checkout/src/client', 'checkout/src/shared', FRAME_KIT],
    server: ['checkout/src/server', 'checkout/src/shared'],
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
