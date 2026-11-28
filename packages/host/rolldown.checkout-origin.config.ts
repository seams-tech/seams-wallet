import * as path from 'node:path';

const PACKAGE_ROOT = process.cwd();

// The script of the checkout frame, in one file. The checkout Worker serves it as a static
// asset beside the frame document.
export default {
  input: path.resolve(PACKAGE_ROOT, '../checkout/src/frame/main.ts'),
  output: {
    file: 'dist/checkout-origin/checkout-frame.js',
    format: 'esm',
    minify: true,
    sourcemap: true,
  },
  resolve: { alias: { '@shared/*': path.resolve(PACKAGE_ROOT, '../shared-ts/src/*') } },
} satisfies import('rolldown').RolldownOptions;
