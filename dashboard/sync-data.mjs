// Copies results and scan reports into public/data for the website, removing anything private:
// malware previews, author names, and commit messages from the incident organisation's repositories.
// Only alerts are published, never the full list of changes.
import { readFileSync, writeFileSync, mkdirSync, readdirSync, existsSync } from "node:fs";

const SRC = new URL("../reports/", import.meta.url);
const OUT = new URL("./public/data/", import.meta.url);
if (!existsSync(SRC)) { console.log("no reports folder, keeping committed data"); process.exit(0); }
mkdirSync(OUT, { recursive: true });

// private name -> public alias, kept in git-ignored config/aliases.json
const ALIASES_FILE = new URL("../config/aliases.json", import.meta.url);
const ALIASES = existsSync(ALIASES_FILE) ? Object.entries(JSON.parse(readFileSync(ALIASES_FILE, "utf8"))) : [];
const anon = (s) => ALIASES.reduce((t, [from, to]) => t.replace(new RegExp(from, "gi"), to), String(s));
const isOrg = (repo) => repo.startsWith("platform-a");

const r = JSON.parse(anon(readFileSync(new URL("results.json", SRC), "utf8")));
writeFileSync(new URL("results.json", OUT), JSON.stringify(r));

// groups file paths into the hiding places shown on the website
function kindOf(p) {
  const f = p.split("/").pop().toLowerCase();
  if (/^(tailwind|postcss|eslint|next|vite|webpack|babel|metro|jest)\.config\./.test(f) || f === ".eslintrc.js") return "Build or lint config";
  if (p.includes(".vscode/")) return "Editor auto-run settings";
  if (f === ".gitignore") return ".gitignore hide-list";
  if (/\.(woff2?|ttf|otf|llf|eot)$/.test(f)) return "Fake font file";
  if (f === "package.json") return "package.json scripts";
  return "Other hidden file";
}
const scans = [];
const monthly = {}; const byKind = {}; let modelOnly = 0, keywordToo = 0;
// projects kept off the public site, listed in git-ignored config/hidden.json
const HIDDEN_FILE = new URL("../config/hidden.json", import.meta.url);
const PRIVATE = existsSync(HIDDEN_FILE) ? new RegExp(JSON.parse(readFileSync(HIDDEN_FILE, "utf8")).pattern, "i") : /$^/;
for (const f of readdirSync(SRC).filter((f) => /^scan-.*\.json$/.test(f) && !PRIVATE.test(f) && !f.startsWith("scan-p-")).sort()) {
  const s = JSON.parse(anon(readFileSync(new URL(f, SRC), "utf8")));
  s.repo = f.slice(5, -5); // report name, e.g. scan-career-pack.json -> career-pack
  const items = s.items.filter((i) => i.alert).map((i) => ({
    id: i.id, commit: i.commit.slice(0, 9), date: i.date, path: i.path, kind: i.kind, viaMerge: i.viaMerge,
    linesAdded: i.linesAdded, score: i.score, signatureHit: i.signatureHit, reasons: i.reasons,
    subject: isOrg(s.repo) ? (i.viaMerge ? "Merge commit" : "Commit") : s.repo === "career-pack" ? "Forged copy of the author's commit" : i.subject,
  }));
  const out = { repo: s.repo, group: isOrg(s.repo) ? "incident" : "personal", threshold: s.threshold, durationMs: s.durationMs,
    summary: { changesScanned: s.summary.changesScanned, alerts: items.length, signatureHits: s.summary.signatureHits,
      alertsMissedBySignature: items.filter((i) => !i.signatureHit).length }, items };
  writeFileSync(new URL(f, OUT), JSON.stringify(out));
  for (const i of items) {
    const m = i.date.slice(0, 7);
    if (m >= "2026-01") { monthly[m] ??= { month: m, incident: 0, personal: 0 }; monthly[m][out.group]++; }
    const k = kindOf(i.path); byKind[k] = (byKind[k] ?? 0) + 1;
    i.signatureHit ? keywordToo++ : modelOnly++;
  }
  scans.push({ file: f, repo: s.repo, group: out.group, alerts: items.length, scanned: s.summary.changesScanned });
}

// the author's personal projects: one combined report, one row per infected repository
{
  const files = readdirSync(SRC).filter((f) => f.startsWith("scan-p-") && f.endsWith(".json"));
  const repos = [], items = []; let scanned = 0, sigHits = 0, ms = 0;
  for (const f of files) {
    const s = JSON.parse(anon(readFileSync(new URL(f, SRC), "utf8"))); const name = f.slice(7, -5);
    if (PRIVATE.test(name)) continue;
    scanned += s.summary.changesScanned; ms += s.durationMs;
    const al = s.items.filter((i) => i.alert);
    if (!al.length) continue;
    sigHits += al.filter((i) => i.signatureHit).length;
    const dates = al.map((i) => i.date.slice(0, 10)).sort();
    repos.push({ repo: name, alerts: al.length, keywordHits: al.filter((i) => i.signatureHit).length, apparentDate: dates[0],
      backdated: dates[0] < "2026-01-01", files: [...new Set(al.map((i) => kindOf(i.path)))] });
    for (const i of al) {
      items.push({ id: `${name}:${i.id}`, commit: i.commit.slice(0, 9), date: i.date, path: `${name}/${i.path}`, kind: i.kind, viaMerge: i.viaMerge,
        linesAdded: i.linesAdded, score: i.score, signatureHit: i.signatureHit, reasons: i.reasons,
        subject: i.date < "2026-01-01" ? "Commit with a forged earlier date" : "Commit" });
      const m = i.date.slice(0, 7);
      if (m >= "2026-01") { monthly[m] ??= { month: m, incident: 0, personal: 0 }; monthly[m].personal++; }
      const k = kindOf(i.path); byKind[k] = (byKind[k] ?? 0) + 1; i.signatureHit ? keywordToo++ : modelOnly++;
    }
  }
  items.sort((a, b) => b.score - a.score);
  repos.sort((a, b) => b.alerts - a.alerts || a.repo.localeCompare(b.repo));
  const out = { repo: "personal-projects", group: "personal", threshold: 0.5, durationMs: ms,
    summary: { changesScanned: scanned, alerts: items.length, signatureHits: sigHits, alertsMissedBySignature: items.filter((i) => !i.signatureHit).length },
    reposScanned: files.length, repos, items };
  writeFileSync(new URL("scan-personal-projects.json", OUT), JSON.stringify(out));
  scans.push({ file: "scan-personal-projects.json", repo: "personal-projects", group: "personal", alerts: items.length, scanned });
}
writeFileSync(new URL("index.json", OUT), JSON.stringify({ scans,
  timeline: Object.values(monthly).sort((a, b) => a.month.localeCompare(b.month)),
  byKind: Object.entries(byKind).map(([kind, n]) => ({ kind, n })).sort((a, b) => b.n - a.n),
  detection: { modelOnly, keywordToo } }));
console.log(`synced results and ${scans.length} sanitised scans`);
