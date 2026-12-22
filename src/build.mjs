#!/usr/bin/env node
/**
 * Makes checker.html and checker.mjs from src/, vendor/ and keys/. It needs Node.js and nothing else.
 *
 *   node src/build.mjs           writes the two files
 *   node src/build.mjs --check   changes nothing; says whether the two files are what the source makes
 *
 * How the files are put together: starting at src/page.js (for the page) or src/cli.js (for the command line),
 * every file that is imported becomes one function, placed before the files that use it. The text of each file is
 * taken as it is; only its `import` and `export` lines are rewritten, because one file cannot import from itself.
 * Nothing is shortened or renamed, so the built files can be read and compared with the source.
 */
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, posix, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const KEY_FILES = ['keys/root-keys.json', 'keys/key-list.json'];
/** The files of `keys/` can be given as text in place of the ones on disk, to build a checker around another root key. */
let givenKeys = {};
const read = (path) => givenKeys[path] ?? readFileSync(resolve(ROOT, path), 'utf8');

const IMPORT = /^import\s+([^;'"]+?)\s+from\s+['"]([^'"]+)['"](\s+with\s+\{\s*type:\s*'json'\s*\})?;?[ \t]*$/gm;
const EXPORT_DECLARATION = /^export\s+((?:async\s+)?(?:function\*?|const|let|class)\s+([A-Za-z_$][\w$]*))/gm;
const EXPORT_LIST = /^export\s*\{([^}]*)\};?[ \t]*$/gm;

/** The name that holds a file's exports inside the built file. */
const holder = (path) => `__${path.replace(/[^A-Za-z0-9]/g, '_')}`;

/**
 * For every position of a JavaScript text: is it code, and not inside a comment or a text in quotes? An example in
 * a comment can hold a line that looks like an import; such a line is left alone.
 */
function codePositions(text) {
  const code = new Uint8Array(text.length);
  let inside = 'code';
  for (let i = 0; i < text.length; i++) {
    const character = text[i];
    const next = text[i + 1];
    if (inside === 'code') {
      if (character === '/' && next === '/') inside = 'line comment';
      else if (character === '/' && next === '*') inside = 'block comment';
      else if (character === "'" || character === '"' || character === '`') inside = character;
      else code[i] = 1;
    } else if (inside === 'line comment') {
      if (character === '\n') inside = 'code';
    } else if (inside === 'block comment') {
      if (character === '*' && next === '/') {
        inside = 'code';
        i++;
      }
    } else if (character === '\\') {
      i++;
    } else if (character === inside || (character === '\n' && inside !== '`')) {
      inside = 'code';
    }
  }
  return code;
}

/** `text.replace(pattern, rewrite)`, but only where the match starts in code. */
function replaceInCode(text, pattern, rewrite) {
  const code = codePositions(text);
  return text.replace(pattern, (...found) => {
    const offset = found.findLast((part) => typeof part === 'number');
    return code[offset] ? rewrite(...found) : found[0];
  });
}

/** `a, b as c` from an import or export list as the members of a JavaScript object pattern or literal. */
function members(list, separator) {
  return list
    .split(',')
    .map((member) => member.trim())
    .filter(Boolean)
    .map((member) => {
      const [name, alias] = member.split(/\s+as\s+/);
      return alias === undefined ? name : separator === ':' ? `${name}: ${alias}` : `${alias}: ${name}`;
    })
    .join(', ');
}

/**
 * One built script: every file the entry needs, each as a function, the entry last.
 * @param {string} entry
 * @param {{ nodeImports: boolean }} options whether the entry may import Node.js modules (`node:fs`)
 */
function bundle(entry, { nodeImports }) {
  const done = new Set();
  const nodeLines = new Set();
  const parts = [];

  const add = (path) => {
    if (done.has(path)) return;
    done.add(path);
    if (path.endsWith('.json')) {
      parts.push(`// ---- ${path} ----\nconst ${holder(path)} = ${read(path).trim()};\n`);
      return;
    }
    const exported = [];
    let body = replaceInCode(read(path), IMPORT, (line, clause, from, json) => {
      if (from.startsWith('node:')) {
        if (!nodeImports) throw new Error(`${path}: the page cannot import ${from}`);
        nodeLines.add(line.trim());
        return '';
      }
      if (!from.startsWith('.')) throw new Error(`${path}: imports ${from}, which is not a file of this repository`);
      const target = posix.join(posix.dirname(path), from);
      if (target.endsWith('.json') !== Boolean(json)) throw new Error(`${path}: a JSON file is imported with { type: 'json' }, and nothing else is`);
      add(target);
      const braces = /^\{([\s\S]*)\}$/.exec(clause);
      const star = /^\*\s+as\s+([A-Za-z_$][\w$]*)$/.exec(clause);
      if (braces) return `const { ${members(braces[1], ':')} } = ${holder(target)};`;
      if (star || json) return `const ${star ? star[1] : clause} = ${holder(target)};`;
      throw new Error(`${path}: cannot rewrite the import ${clause}`);
    });
    body = replaceInCode(body, EXPORT_DECLARATION, (line, declaration, name) => {
      exported.push(name);
      return declaration;
    });
    body = replaceInCode(body, EXPORT_LIST, (line, list) => {
      exported.push(members(list, '='));
      return '';
    });
    replaceInCode(body, /^(?:import|export)\b.*$/gm, (line) => {
      throw new Error(`${path}: cannot rewrite the line: ${line}`);
    });
    parts.push(`// ---- ${path} ----\nconst ${holder(path)} = (() => {\n${body.trimEnd()}\nreturn { ${exported.join(', ')} };\n})();\n`);
  };

  add(entry);
  return { nodeLines: [...nodeLines].sort(), code: parts.join('\n') };
}

const MADE_FROM = 'This file is made by src/build.mjs from src/, vendor/ and keys/. Do not edit it: change the source and build again.';

function commandLineFile() {
  const { nodeLines, code } = bundle('src/cli.js', { nodeImports: true });
  return [
    '// NoveraSwap receipt checker, on the command line: node checker.mjs receipt.json',
    '// It reads the files it is given and makes no network request. `node checker.mjs --help` shows the options.',
    `// ${MADE_FROM}`,
    ...nodeLines,
    '',
    code,
  ].join('\n');
}

/** The value a content security policy names an inline script or style by. */
const policyHash = (text) => `'sha256-${createHash('sha256').update(text, 'utf8').digest('base64')}'`;

function pageFile() {
  const { code } = bundle('src/page.js', { nodeImports: false });
  const script = `\n'use strict';\n${code}`;
  if (/<\/script|<!--/i.test(script)) throw new Error('the script holds text that would end a <script> element early');
  const template = read('src/page.html');
  const style = /<style>([\s\S]*?)<\/style>/.exec(template);
  if (!style || template.split('{{SCRIPT}}').length !== 2 || template.split('{{CONTENT_SECURITY_POLICY}}').length !== 2) throw new Error('src/page.html: one <style>, one {{SCRIPT}} and one {{CONTENT_SECURITY_POLICY}} are expected');
  // Nothing may be loaded or sent: no default source at all, and only this one script and this one style sheet,
  // each named by its hash.
  const policy = `default-src 'none'; script-src ${policyHash(script)}; style-src ${policyHash(style[1])}; base-uri 'none'; form-action 'none'`;
  const [beforeScript, afterScript] = template.split('\n{{SCRIPT}}\n');
  return `${beforeScript}${script}${afterScript}`.replace('{{CONTENT_SECURITY_POLICY}}', policy).replace('<!doctype html>\n', `<!doctype html>\n<!-- ${MADE_FROM} -->\n`);
}

/**
 * The two built files, as text.
 * @param {Record<string, string>} [keys] other content for `keys/root-keys.json` and `keys/key-list.json`
 */
export function buildFiles(keys = {}) {
  if (Object.keys(keys).some((path) => !KEY_FILES.includes(path))) throw new Error('only the files of keys/ can be given');
  givenKeys = keys;
  try {
    return { 'checker.html': pageFile(), 'checker.mjs': commandLineFile() };
  } finally {
    givenKeys = {};
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const check = process.argv.includes('--check');
  let stale = false;
  for (const [name, text] of Object.entries(buildFiles())) {
    const sha256 = createHash('sha256').update(text, 'utf8').digest('hex');
    if (check) {
      const same = read(name) === text;
      stale ||= !same;
      process.stdout.write(`${same ? 'same as built from the source' : 'DIFFERENT from what the source makes'}: ${name}\n`);
    } else {
      writeFileSync(resolve(ROOT, name), text);
      process.stdout.write(`${sha256}  ${name}\n`);
    }
  }
  if (stale) process.exitCode = 1;
}
