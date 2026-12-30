import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, statSync } from 'node:fs';
import { mkdir, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

const testDir = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(testDir, '..');
const repoRoot = path.resolve(webDir, '..');
const srcDir = path.join(webDir, 'src');
const distDir = path.join(repoRoot, 'internal', 'webui', 'dist');
const downloadsDir = path.join(distDir, 'downloads');
const installShPath = path.join(distDir, 'install.sh');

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

function fileAt(baseDir, rel) {
  return path.join(baseDir, ...rel.split('/'));
}

test('node web/build.mjs generates dist assets and preserves downloads/ and install.sh', async () => {
  await mkdir(downloadsDir, { recursive: true });
  const sentinelName = `.build-test-sentinel-${process.pid}-${Date.now()}`;
  const sentinelPath = path.join(downloadsDir, sentinelName);
  await writeFile(sentinelPath, 'keep-download-sentinel');

  const createdInstall = !existsSync(installShPath);
  const installBefore = createdInstall ? '#!/bin/sh\necho build-test-sentinel\n' : await readFile(installShPath, 'utf8');
  if (createdInstall) {
    await writeFile(installShPath, installBefore);
  }

  const staleAsset = path.join(distDir, 'assets', '.stale-build-test-sentinel');
  await mkdir(path.dirname(staleAsset), { recursive: true });
  await writeFile(staleAsset, 'stale');

  try {
    const result = spawnSync(process.execPath, ['web/build.mjs'], {
      cwd: repoRoot,
      encoding: 'utf8',
    });
    assert.equal(result.status, 0, `web/build.mjs failed: ${result.stderr || result.stdout}`);

    // dist/index.html references generated CSS and JS.
    const indexHtml = await readFile(path.join(distDir, 'index.html'), 'utf8');
    assert.match(indexHtml, /\/assets\/styles\.css/);
    assert.match(indexHtml, /\/assets\/app\.js/);
    assert.match(indexHtml, /<div id="app"/);

    // The boot fallback script is inline so it still runs when app.js fails
    // to load (for example from stale browser-cached modules), and it must be
    // syntactically valid as classic script.
    const bootScript = indexHtml.match(/<script>\s*([\s\S]*?)<\/script>/);
    assert.ok(bootScript, 'index.html should include the inline boot fallback script');
    assert.doesNotThrow(() => new Function(bootScript[1]), 'inline boot fallback script must parse');
    assert.match(indexHtml, /__fugareBootOk/);
    assert.match(indexHtml, /__fugareBootFail/);

    // dist/assets contains CSS and JS outputs.
    const cssStat = statSync(path.join(distDir, 'assets', 'styles.css'));
    assert.ok(cssStat.size > 0, 'dist/assets/styles.css should be non-empty');
    const appStat = statSync(path.join(distDir, 'assets', 'app.js'));
    assert.ok(appStat.size > 0, 'dist/assets/app.js should be non-empty');
    assert.equal(existsSync(staleAsset), false, 'stale generated asset should be removed');

    // Every web/src file is copied to dist/assets with identical content.
    const sourceFiles = await listFiles(srcDir);
    assert.ok(sourceFiles.includes('styles.css'));
    for (const rel of sourceFiles) {
      const dest = fileAt(path.join(distDir, 'assets'), rel);
      assert.ok(existsSync(dest), `missing built asset assets/${rel}`);
      const [srcContent, destContent] = await Promise.all([readFile(fileAt(srcDir, rel)), readFile(dest)]);
      assert.deepEqual(destContent, srcContent, `built asset assets/${rel} differs from source`);
    }

    const expectedAssets = [
      'assets/styles.css',
      'assets/app.js',
      'assets/api.js',
      'assets/lib/format.js',
      'assets/lib/tokens.js',
      'assets/components/enrollmentTokens.js',
      'assets/pages/decisions.js',
      'assets/pages/events.js',
      'assets/pages/audit.js',
      'assets/pages/rules.js',
      'assets/pages/settings.js',
      'assets/pages/ai.js',
    ];
    for (const rel of expectedAssets) {
      assert.ok(statSync(path.join(distDir, ...rel.split('/'))).size > 0, `missing or empty ${rel}`);
    }

    // downloads/ and install.sh survive the build untouched.
    assert.equal(await readFile(sentinelPath, 'utf8'), 'keep-download-sentinel');
    assert.equal(await readFile(installShPath, 'utf8'), installBefore);
  } finally {
    await rm(sentinelPath, { force: true });
    if (createdInstall) {
      await rm(installShPath, { force: true });
    }
  }
});

test('every web/src/**/*.js module passes node --check', async () => {
  const jsFiles = (await listFiles(srcDir)).filter((rel) => rel.endsWith('.js'));
  const required = [
    'app.js',
    'api.js',
    'lib/format.js',
    'lib/dom.js',
    'pages/login.js',
    'pages/overview.js',
    'pages/servers.js',
    'pages/decisions.js',
    'pages/events.js',
    'pages/audit.js',
    'pages/rules.js',
    'pages/settings.js',
    'pages/ai.js',
  ];
  for (const rel of required) {
    assert.ok(jsFiles.includes(rel), `missing required source web/src/${rel}`);
  }
  for (const rel of jsFiles) {
    const check = spawnSync(process.execPath, ['--check', fileAt(srcDir, rel)], { encoding: 'utf8' });
    assert.equal(check.status, 0, `node --check failed for web/src/${rel}: ${check.stderr || check.stdout}`);
  }
  const buildCheck = spawnSync(process.execPath, ['--check', path.join(webDir, 'build.mjs')], {
    encoding: 'utf8',
  });
  assert.equal(buildCheck.status, 0, `node --check failed for web/build.mjs: ${buildCheck.stderr}`);
});

test('placeholder pages export title and render for uniform loading', async () => {
  for (const name of ['decisions', 'events', 'audit', 'rules', 'settings', 'ai']) {
    const mod = await import(pathToFileURL(path.join(srcDir, 'pages', `${name}.js`)).href);
    assert.equal(typeof mod.title, 'string', `${name}.js should export a title`);
    assert.equal(typeof mod.render, 'function', `${name}.js should export render`);
  }
});

test('app.js wires hash routes and uniformly loads every placeholder page', async () => {
  const appSource = await readFile(path.join(srcDir, 'app.js'), 'utf8');
  assert.match(appSource, /__fugareBootOk/, 'app.js should clear the boot watchdog after shell creation');
  assert.match(appSource, /__fugareBootFail/, 'app.js should surface startup failures instead of leaving the boot screen stuck');
  for (const hash of [
    '#/login',
    '#/overview',
    '#/servers',
    '#/decisions',
    '#/rules',
    '#/events',
    '#/ai',
    '#/audit',
    '#/settings',
  ]) {
    assert.ok(appSource.includes(`'${hash}'`), `app.js should define route ${hash}`);
  }
  for (const page of ['decisions', 'events', 'audit', 'rules', 'settings', 'ai']) {
    assert.match(
      appSource,
      new RegExp(`() => import\\('\\./pages/${page}\\.js'\\)`),
      `app.js should lazy-load pages/${page}.js`,
    );
  }
});

test('web/package.json is an ESM package with zero npm dependencies', async () => {
  const pkg = JSON.parse(await readFile(path.join(webDir, 'package.json'), 'utf8'));
  assert.equal(pkg.type, 'module');
  assert.equal(pkg.dependencies, undefined);
  assert.equal(pkg.devDependencies, undefined);
  assert.equal(pkg.optionalDependencies, undefined);
  assert.equal(existsSync(path.join(webDir, 'package-lock.json')), false);
  assert.equal(existsSync(path.join(webDir, 'node_modules')), false);
});
