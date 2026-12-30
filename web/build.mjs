#!/usr/bin/env node
// Zero-dependency build script for the fugare web panel.
//
// It copies web/index.html and every file under web/src/** into
// internal/webui/dist (index.html at the root, source files under assets/) so
// that `go:embed all:dist` in internal/webui can serve the panel. The build
// only replaces the generated index.html and assets/ directory; existing
// downloads/ (agent binaries) and install.sh are always preserved.

import { copyFile, mkdir, readdir, rm } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const webDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(webDir, '..');

export const defaultPaths = {
  webDir,
  indexFile: path.join(webDir, 'index.html'),
  srcDir: path.join(webDir, 'src'),
  distDir: path.join(repoRoot, 'internal', 'webui', 'dist'),
};

/**
 * Recursively collect files under dir. Returns paths relative to dir using
 * forward slashes, sorted for deterministic output.
 */
async function listFiles(dir, prefix = '') {
  const entries = await readdir(dir, { withFileTypes: true });
  const files = [];
  for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.isDirectory()) {
      files.push(...(await listFiles(path.join(dir, entry.name), rel)));
    } else if (entry.isFile()) {
      files.push(rel);
    }
  }
  return files;
}

/**
 * Build the web panel.
 *
 * @param {{ indexFile?: string, srcDir?: string, distDir?: string }} [options]
 * @returns {Promise<{ distDir: string, indexFile: string, assetsDir: string, files: string[] }>}
 */
export async function buildWeb(options = {}) {
  const indexFile = options.indexFile ?? defaultPaths.indexFile;
  const srcDir = options.srcDir ?? defaultPaths.srcDir;
  const distDir = options.distDir ?? defaultPaths.distDir;

  const assetsDir = path.join(distDir, 'assets');

  // Validate the source tree before touching any build output.
  const sourceFiles = await listFiles(srcDir);
  for (const required of ['app.js', 'styles.css']) {
    if (!sourceFiles.includes(required)) {
      throw new Error(`web/build: missing required source file src/${required}`);
    }
  }

  await mkdir(distDir, { recursive: true });

  // Only remove generated panel artifacts. downloads/ and install.sh live
  // directly under distDir and must survive every rebuild.
  await rm(assetsDir, { recursive: true, force: true });
  await mkdir(assetsDir, { recursive: true });

  await copyFile(indexFile, path.join(distDir, 'index.html'));

  const builtFiles = [];
  for (const rel of sourceFiles) {
    const dest = path.join(assetsDir, ...rel.split('/'));
    await mkdir(path.dirname(dest), { recursive: true });
    await copyFile(path.join(srcDir, ...rel.split('/')), dest);
    builtFiles.push(`assets/${rel}`);
  }

  return {
    distDir,
    indexFile: path.join(distDir, 'index.html'),
    assetsDir,
    files: builtFiles,
  };
}

const invokedDirectly =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (invokedDirectly) {
  try {
    const result = await buildWeb();
    console.log(
      `web/build: wrote index.html and ${result.files.length} asset(s) to ${path.relative(process.cwd(), result.distDir) || '.'}`,
    );
  } catch (err) {
    console.error(`web/build: build failed: ${err instanceof Error ? err.message : String(err)}`);
    process.exitCode = 1;
  }
}
