import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import postcss from 'postcss';
import { expect, test } from 'vitest';

const sourceDir = dirname(fileURLToPath(import.meta.url));

function cssFiles(directory) {
  return readdirSync(directory, { withFileTypes: true }).flatMap(entry => {
    const path = join(directory, entry.name);
    return entry.isDirectory() ? cssFiles(path) : path.endsWith('.css') ? [path] : [];
  });
}

const textVariable = /^var\(--text-(?:11|12|13|14|16|20|24|28)\)$/;
const absoluteSize = /^(\d+(?:\.\d+)?)px$/;
const familyVariable = /^var\(--font-(?:sans|mono)\)$/;
const shorthand = /^(?:(?:normal|italic|oblique|small-caps|bold|bolder|lighter|[1-9]00)\s+)*(var\(--text-(?:11|12|13|14|16|20|24|28)\)|\d+(?:\.\d+)?px)(?:\s*\/\s*(?:normal|\d+(?:\.\d+)?(?:px|rem|em|%)?))?\s+var\(--font-(?:sans|mono)\)$/;

function safeSize(value) {
  value = value.trim();
  if (textVariable.test(value) || /^(?:inherit|initial|unset|revert|revert-layer)$/.test(value)) return true;
  const absolute = value.match(absoluteSize);
  if (absolute) return Number(absolute[1]) >= 11;
  const clamp = value.match(/^clamp\(\s*(\d+(?:\.\d+)?)px\s*,\s*\d+(?:\.\d+)?vw\s*,\s*(\d+(?:\.\d+)?)px\s*\)$/);
  return Boolean(clamp && Number(clamp[1]) >= 11 && Number(clamp[2]) >= 11);
}

test('font size guard rejects undersized and unverified units', () => {
  for (const size of ['9px', '10px', '0.5rem', '.5em', 'var(--other)']) expect(safeSize(size)).toBe(false);
  for (const size of ['11px', 'var(--text-12)', 'clamp(20px, 2vw, 27px)']) expect(safeSize(size)).toBe(true);
});

test('CSS uses shared font families and text is at least 11px', () => {
  const violations = [];
  for (const file of cssFiles(sourceDir)) {
    const css = postcss.parse(readFileSync(file, 'utf8'), { from: file });
    css.walkDecls(declaration => {
      const { prop, value } = declaration;
      if (!['font', 'font-family', 'font-size'].includes(prop) && !prop.startsWith('--text-')) return;
      const location = `${file}:${declaration.source.start.line}`;
      const fontSize = prop === 'font' ? value.trim().match(shorthand)?.[1] : value;
      if ((prop === 'font-size' || prop.startsWith('--text-') || fontSize && prop === 'font') &&
          !safeSize(fontSize)) {
        violations.push(`${location}: text size below 11px or not verifiable`);
      }
      if (prop === 'font-family' && declaration.parent.name === 'font-face' &&
          !/^['"](?:Inter|JetBrains Mono)['"]$/.test(value.trim())) {
        violations.push(`${location}: unexpected font face`);
      }
      if ((prop === 'font' || prop === 'font-family') && declaration.parent.name !== 'font-face' &&
          !/^(?:inherit|initial|unset|revert|revert-layer)$/.test(value.trim()) &&
          !(prop === 'font-family' ? familyVariable : shorthand).test(value.trim())) {
        violations.push(`${location}: font must use a shared family variable`);
      }
    });
  }
  expect(violations).toEqual([]);
});