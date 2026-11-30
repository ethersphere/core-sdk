import { build } from 'esbuild'
import { readdirSync, rmSync } from 'node:fs'
import { getEntryPoints, getSkippedEntryPoints } from './entry-points.mjs'

const skipped = getSkippedEntryPoints()
if (skipped.length > 0) {
    console.log(`Skipping not-yet-implemented entry points: ${skipped.join(', ')}`)
}

if (getEntryPoints().length === 0) {
    console.log('No entry points implemented yet - nothing to build.')
    process.exit(0)
}

const outdir = process.argv[2] ?? 'dist'
rmSync(outdir, { recursive: true, force: true })

// Every source file becomes its own output module, so all subpaths share one copy of each class.
const sourceFiles = readdirSync('src', { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.endsWith('.ts') && !entry.name.endsWith('.d.ts'))
    .map((entry) => `${entry.parentPath}/${entry.name}`)

function keepRelativeImportsExternal(extension) {
    return {
        name: 'keep-relative-imports-external',
        setup(build) {
            build.onResolve({ filter: /^\.\.?\// }, (args) =>
                args.kind === 'entry-point' ? undefined : { path: args.path.replace(/\.js$/, extension), external: true }
            )
        }
    }
}

const shared = {
    entryPoints: sourceFiles,
    bundle: true,
    outbase: 'src',
    outdir,
    target: 'es2022',
    sourcemap: true,
    external: ['@noble/curves', '@noble/curves/*']
}

await build({ ...shared, format: 'esm', platform: 'neutral', plugins: [keepRelativeImportsExternal('.js')] })
await build({
    ...shared,
    format: 'cjs',
    platform: 'node',
    outExtension: { '.js': '.cjs' },
    plugins: [keepRelativeImportsExternal('.cjs')]
})
