import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

async function main() {
  const file = resolve(process.cwd(), 'intel/curated-threats.json');
  const raw = await readFile(file, 'utf8');
  const urls = Array.from(new Set(raw.match(/https?:\/\/[^\s"'<>]+/g) ?? []));
  let broken = 0;
  console.log(`\nMASB Curated Threat-Intel Link Integrity Audit (${urls.length} unique URLs)\n`);
  for (const u of urls) {
    try {
      const r = await fetch(u, {
        method: 'GET',
        redirect: 'follow',
        signal: AbortSignal.timeout(8000),
        headers: { 'user-agent': 'Mozilla/5.0 (compatible; MASB-LinkAudit/1.0)' },
      });
      if (!r.ok) {
        console.error(`  [BROKEN ${r.status}] ${u}`);
        broken++;
      } else {
        console.log(`  [OK ${r.status}]     ${u}`);
      }
    } catch (err) {
      console.error(`  [ERR]        ${u} (${(err as Error).message})`);
      broken++;
    }
  }
  console.log(`\n  Result: ${urls.length - broken}/${urls.length} verified live (${broken} broken)\n`);
  if (broken > 0) process.exit(1);
}

main().catch((err) => { console.error(err); process.exit(1); });
