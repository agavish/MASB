#!/usr/bin/env node
/**
 * Extracts the current package.json version's section from CHANGELOG.md
 * and prints it (default) or publishes/updates the GitHub Release (--publish).
 *
 * Usage:
 *   node scripts/release-notes.mjs            # print notes for current package.json version
 *   node scripts/release-notes.mjs --publish  # create or update GitHub Release v<version>
 */
import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';

const pkg = JSON.parse(readFileSync(resolve('package.json'), 'utf8'));
const version = process.argv.find((a) => a.startsWith('--version='))?.split('=')[1] ?? pkg.version;
const tag = `v${version.replace(/^v/, '')}`;
const changelog = readFileSync(resolve('CHANGELOG.md'), 'utf8');

const headerRe = new RegExp(`^## \\[${version.replace(/^v/, '').replace(/\./g, '\\.')}\\][^\\n]*\\n`, 'm');
const match = headerRe.exec(changelog);
if (!match) {
  console.error(`Could not find section for [${version}] in CHANGELOG.md`);
  process.exit(1);
}
const start = match.index + match[0].length;
const rest = changelog.slice(start);
const nextHeader = /^## \[/m.exec(rest);
const notes = (nextHeader ? rest.slice(0, nextHeader.index) : rest).trim();

if (!process.argv.includes('--publish')) {
  console.log(notes);
  process.exit(0);
}

const title = `MASB ${tag}`;
const exists = (() => {
  try {
    execFileSync('gh', ['release', 'view', tag], { stdio: 'pipe' });
    return true;
  } catch {
    return false;
  }
})();

if (exists) {
  execFileSync('gh', ['release', 'edit', tag, '--title', title, '--notes', notes], { stdio: 'inherit' });
} else {
  execFileSync('gh', ['release', 'create', tag, '--title', title, '--notes', notes, '--latest'], { stdio: 'inherit' });
}
