import * as path from 'node:path';

const PACKAGES_ROOT = path.resolve(import.meta.dirname, '../packages');
const SHARED_ROOT = path.join(PACKAGES_ROOT, 'shared-ts/src');

type ModuleGraph = {
  getModuleInfo(
    id: string,
  ): { importedIds: readonly string[]; dynamicallyImportedIds: readonly string[] } | null;
};

export type PublishedPackage = {
  readonly name: string;
  /** The folder of the package in `packages`. */
  readonly folder: string;
  /**
   * Each published path, and the folders of `packages` whose modules it can bundle. A path
   * without the Worker's folder cannot ship server code, also by way of a module in between.
   */
  readonly paths: Readonly<Record<string, readonly string[]>>;
  /** The pure helpers of `shared-ts` that each path can bundle. */
  readonly sharedHelpers: readonly string[];
  readonly external: readonly string[];
};

/**
 * The build of a package that has no Seams dependency: each published path bundles its own
 * source and the listed helpers, and the build fails for a module from anywhere else.
 */
export function publishedPackageBuild(spec: PublishedPackage) {
  const entry = (name: string): string =>
    path.join(PACKAGES_ROOT, spec.folder, 'src', name, 'index.ts');
  const helpers = new Set(spec.sharedHelpers.map((helper) => path.join(SHARED_ROOT, helper)));
  const inFolder = (file: string, folder: string): boolean =>
    file.startsWith(path.join(PACKAGES_ROOT, folder) + path.sep);

  const pathRules = {
    name: 'published-path-rules',
    buildEnd(this: ModuleGraph) {
      const refused = new Set<string>();
      for (const [name, folders] of Object.entries(spec.paths)) {
        const seen = new Set<string>();
        const queue = [entry(name)];
        for (let id = queue.pop(); id; id = queue.pop()) {
          if (seen.has(id) || id.startsWith('\0') || spec.external.includes(id)) continue;
          seen.add(id);
          const file = path.resolve(id.replace(/\?.*$/, ''));
          if (!helpers.has(file) && !folders.some((folder) => inFolder(file, folder))) {
            refused.add(`/${name}: ${path.relative(PACKAGES_ROOT, file)}`);
          }
          const info = this.getModuleInfo(id);
          queue.push(...(info?.importedIds ?? []), ...(info?.dynamicallyImportedIds ?? []));
        }
      }
      if (refused.size > 0) {
        throw new Error(`${spec.name} must not bundle:\n  ${[...refused].join('\n  ')}`);
      }
    },
  };

  return {
    input: Object.keys(spec.paths).map(entry),
    external: [...spec.external],
    output: {
      dir: 'dist/esm',
      format: 'esm',
      preserveModules: true,
      preserveModulesRoot: PACKAGES_ROOT,
      sourcemap: true,
    },
    resolve: { alias: { '@shared/*': path.join(SHARED_ROOT, '*') } },
    plugins: [pathRules],
  } satisfies import('rolldown').RolldownOptions;
}
