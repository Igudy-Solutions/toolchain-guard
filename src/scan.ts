// Scans a repository's history and scores every toolchain-file change.
// Usage: npx tsx src/scan.ts <path-to-repo> [--threshold 0.5] [--name report-name]
// Read-only: git is asked to print history; nothing in the scanned repo is built or executed.
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { basename, resolve } from "node:path";
import { RandomForestClassifier } from "ml-random-forest";
import { readToolchainHistory } from "./git.js";
import { extract, explain, FEATURES, fileKind, signatureBaseline } from "./features.js";

const repo = resolve(process.argv[2] || ".");
const thrArg = process.argv.indexOf("--threshold");
const threshold = thrArg > 0 ? Number(process.argv[thrArg + 1]) : 0.5;

const saved = JSON.parse(readFileSync(new URL("../models/model.json", import.meta.url), "utf8"));
if (saved.features.join() !== FEATURES.map((f) => f.key).join()) throw new Error("model.json was trained with different features; rerun train.ts");
const model = RandomForestClassifier.load(saved.model);

const nameArg = process.argv.indexOf("--name");
const name = nameArg > 0 ? process.argv[nameArg + 1] : basename(repo);
const t0 = Date.now();
const changes = readToolchainHistory(repo, name).filter((c) => c.added.length > 0);
const X = changes.map((c) => extract(c));
const scores: number[] = X.length ? model.predictProbability(X, 1) : [];

const items = changes.map((c, i) => ({
  id: `${c.commit.slice(0, 9)}:${c.path}`,
  commit: c.commit,
  date: c.date,
  author: c.author,
  subject: c.subject,
  path: c.path,
  kind: fileKind(c.path),
  viaMerge: c.parents > 1,
  linesAdded: c.added.length,
  score: +scores[i].toFixed(3),
  alert: scores[i] >= threshold,
  signatureHit: signatureBaseline(c) === 1,
  reasons: explain(c),
  // a short, defanged preview: printable characters only, long whitespace collapsed
  preview: c.added.join("\n").slice(0, 400).replace(/ {20,}/g, (m) => `[${m.length} spaces]`).replace(/[^\x20-\x7e\n]/g, "·").slice(0, 240),
}));
items.sort((a, b) => b.score - a.score);

const report = {
  repo: name,
  scannedAt: new Date().toISOString(),
  threshold,
  durationMs: Date.now() - t0,
  summary: {
    changesScanned: items.length,
    alerts: items.filter((i) => i.alert).length,
    signatureHits: items.filter((i) => i.signatureHit).length,
    byKind: items.reduce((m: Record<string, number>, i) => ((m[i.kind] = (m[i.kind] || 0) + 1), m), {}),
  },
  items,
};
mkdirSync(new URL("../reports/", import.meta.url), { recursive: true });
const out = new URL(`../reports/scan-${name}.json`, import.meta.url);
writeFileSync(out, JSON.stringify(report, null, 2));

console.log(`Scanned ${items.length} toolchain changes in ${name} in ${report.durationMs} ms`);
console.log(`Alerts (score >= ${threshold}): ${report.summary.alerts} | signature-scan hits: ${report.summary.signatureHits}`);
for (const i of items.filter((x) => x.alert).slice(0, 15)) {
  console.log(`\n[${i.score.toFixed(2)}] ${i.date.slice(0, 10)} ${i.commit.slice(0, 9)} ${i.path}${i.viaMerge ? " (merge)" : ""}`);
  for (const r of i.reasons) console.log(`   - ${r}`);
}
console.log(`\nReport written to ${out.pathname}`);
