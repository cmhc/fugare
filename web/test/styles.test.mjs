import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const testDir = path.dirname(fileURLToPath(import.meta.url));
const cssPath = path.resolve(testDir, '..', 'src', 'styles.css');

async function loadCss() {
  const css = await readFile(cssPath, 'utf8');
  return css.replace(/\/\*[\s\S]*?\*\//g, '');
}

function findBlock(css, openIndex) {
  let depth = 0;
  for (let i = openIndex; i < css.length; i++) {
    if (css[i] === '{') depth += 1;
    else if (css[i] === '}') {
      depth -= 1;
      if (depth === 0) return css.slice(openIndex + 1, i);
    }
  }
  throw new Error('unbalanced braces in styles.css');
}

function mediaBlock(css, query) {
  const match = query.exec(css);
  assert.ok(match, `expected media query ${query}`);
  const openIndex = css.indexOf('{', match.index);
  return findBlock(css, openIndex);
}

test('every color-mix() declaration has a same-property fallback before it', async () => {
  const css = await loadCss();
  const ruleRe = /([^{}]+)\{([^{}]*)\}/g;
  const missing = [];
  let match;
  while ((match = ruleRe.exec(css)) !== null) {
    const selector = match[1].trim().replace(/\s+/g, ' ');
    const seen = new Map();
    for (const declaration of match[2].split(';')) {
      const colon = declaration.indexOf(':');
      if (colon < 0) continue;
      const prop = declaration.slice(0, colon).trim().toLowerCase();
      const value = declaration
        .slice(colon + 1)
        .trim()
        .replace(/\s*!important\s*$/i, '');
      if (!prop || !value) continue;
      if (value.includes('color-mix(')) {
        const fallback = seen.get(prop);
        if (!fallback || fallback.includes('color-mix(')) {
          missing.push(`${selector} { ${prop}: ${value} }`);
        }
      }
      seen.set(prop, value);
    }
  }
  assert.deepEqual(missing, [], 'color-mix() declarations without a plain fallback');
});

test('cards uniformly separate adjacent direct children including forms and tables', async () => {
  const css = await loadCss();

  const childReset = css.match(/\.card:not\(\.draft-card\)\s*>\s*\*\s*\{([^}]*)\}/);
  assert.ok(childReset, 'expected a rule resetting direct card child margins');
  assert.match(childReset[1], /(?:^|;)\s*margin-top:\s*0\b/);
  assert.match(childReset[1], /(?:^|;)\s*margin-bottom:\s*0\b/);

  const rhythm = css.match(/\.card:not\(\.draft-card\)\s*>\s*\*\s*\+\s*\*\s*\{([^}]*)\}/);
  assert.ok(rhythm, 'expected a rule adding vertical rhythm between direct card children');
  const gap = rhythm[1].match(/(?:^|;)\s*margin-top:\s*(\d+)px/);
  assert.ok(gap, 'expected card child rhythm to set a pixel margin-top');
  assert.ok(Number(gap[1]) >= 12, `card vertical rhythm should be visible, got ${gap[1]}px`);
});

test('sidebar exit button keeps auto width on mobile and a 44px coarse-pointer target', async () => {
  const css = await loadCss();

  const mobile = mediaBlock(css, /@media\s*\(max-width:\s*760px\)/);
  assert.match(
    mobile,
    /(?:^|\})\s*\.btn\.btn-sidebar\s*\{[^}]*\bwidth:\s*auto\b/,
    '.btn.btn-sidebar must override the base width inside the 760px media query',
  );

  const coarse = mediaBlock(css, /@media\s*\(pointer:\s*coarse\)/);
  assert.match(
    coarse,
    /\.btn\.btn-sidebar\b[^{}]*\{[^}]*\bmin-height:\s*44px\b/,
    '.btn.btn-sidebar must be included in the coarse-pointer 44px rule',
  );
});
