// Builds the labelled dataset from the incident organisation's repositories and the author's other projects.
// Ground truth comes from the human remediation: a line is "known malicious" when a remediation
// commit removed it and it did not exist in the repository before the incident period.
// Usage: npx tsx src/build-dataset.ts
import { readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { readToolchainHistory, FileChange } from "./git.js";

// Repositories and the manual audit list live in config/ (git-ignored, because they name private client
// repositories). See config/repos.example.json and config/audit.example.json for the format.
const CFG = JSON.parse(readFileSync("config/repos.json", "utf8")) as { root: string; curated: [string, string][]; other: string[] };
// "curated" repositories: the incident organisation, whose remediation was done line by line and is trusted directly
const REPOS: [string, string][] = CFG.curated.map(([p, n]) => [`${CFG.root}/${p}`, n]);
const CURATED = new Set(REPOS.map(([, n]) => n));
// the author's other projects (employer repositories are deliberately excluded)
const BENIGN_REPOS: [string, string][] = CFG.other.map((r) => [`${CFG.root}/${r}`, r.toLowerCase().replace(/[^a-z0-9]+/g, "-")]);

const REMEDIATION = /(malware|payload|injection|persistence|hide-list|supply-chain artifacts|stripped|excluding injected|excluding DEV#POPPER)/i;
const INCIDENT_START = "2026-05-01";

const norm = (l: string) => l.trim();

export interface Sample extends FileChange {
  id: string;
  label: 0 | 1;
  campaign: "lazarus-polinrider" | "devpopper" | "none";
}

/** True when the file is what its name claims: a real font (by magic bytes) or markdown. */
export function isGenuineAsset(c: { path: string; added: string[] }): boolean {
  const head = c.added.join("\n").slice(0, 64);
  if (/\.md$/i.test(c.path)) return true;
  if (!/\.(woff2?|ttf|otf|eot|svg|llf)$/i.test(c.path)) return false;
  return (
    head.startsWith("wOFF") ||
    head.startsWith("wOF2") ||
    head.startsWith("\u0000\u0001\u0000\u0000") ||
    head.startsWith("OTTO") ||
    /FFTM/.test(head) ||
    head.slice(34, 36) === "LP" ||
    /<\?xml|<svg/.test(head)
  );
}

function campaignFor(date: string): Sample["campaign"] {
  return date < "2026-08-01" ? "lazarus-polinrider" : "devpopper";
}

// Label audit (iteration 3). The first evaluation flagged changes in the author's other projects that had been
// assumed clean. Each was inspected as text (never executed); confirmed cases are listed in config/audit.json with
// the evidence. Everything else keeps the automatic label. See paper section 4.2.
const AUDIT = JSON.parse(readFileSync("config/audit.json", "utf8")) as { malicious: Record<string, string>; benign: Record<string, string> };
const AUDITED_MALICIOUS = AUDIT.malicious, AUDITED_BENIGN = AUDIT.benign;

function main() {
  // Every repository is processed with the same rules (iteration 3); before the audit only the incident organisation was labelled.
  const all: FileChange[] = [];
  for (const [path, name] of [...REPOS, ...BENIGN_REPOS]) {
    try {
      const c = readToolchainHistory(path, name);
      console.log(name, c.length, "toolchain file changes");
      all.push(...c);
    } catch {
      console.log(name, "skipped (not a git repository)");
    }
  }

  // 1. lines that pre-date the incident are never treated as malicious
  const preIncident = new Set<string>();
  // (the cut-off date comes from the incident timeline, so only the curated repositories define it; another project, for
  // example, was already infected in April 2026)
  for (const c of all) if (CURATED.has(c.repo) && c.date < INCIDENT_START) c.added.forEach((l) => preIncident.add(norm(l)));

  // 2. lines removed by remediation commits (in any repository) = known-malicious content
  // The incident organisation's remediation was curated line by line during the incident, so its removals are trusted directly.
  // Elsewhere, clean-ups sometimes reverted whole files, removing ordinary edits too; there a removed line
  // counts only if clean-ups in at least two different repositories removed it (payloads are copied across
  // repositories; ordinary app edits are not).
  const malicious = new Set<string>();
  const removedIn = new Map<string, Set<string>>();
  const remediationCommits = new Set<string>();
  for (const c of all) {
    if (!REMEDIATION.test(c.subject)) continue;
    remediationCommits.add(c.commit);
    for (const l of c.removed) {
      const n = norm(l);
      if (n.length < 6 || preIncident.has(n)) continue;
      if (CURATED.has(c.repo)) malicious.add(n);
      if (!removedIn.has(n)) removedIn.set(n, new Set());
      removedIn.get(n)!.add(c.repo);
    }
  }
  for (const [n, repos] of removedIn) if (repos.size >= 2) malicious.add(n);
  console.log("remediation commits:", remediationCommits.size, "| known-malicious lines:", malicious.size);

  // 3. label every change that ADDS known-malicious content, plus audited changes
  const samples: Sample[] = [];
  const seen = new Set<string>();
  const sorted = [...all].sort((a, b) => a.date.localeCompare(b.date));
  let byRule = 0, byAudit = 0;
  for (const c of sorted) {
    const id = `${c.repo}:${c.commit.slice(0, 9)}:${c.path}`;
    const audited = id in AUDITED_MALICIOUS;
    if (c.added.length === 0 || (REMEDIATION.test(c.subject) && !audited)) continue;
    // remediation sometimes deleted whole folders (e.g. public/fonts): a genuine font or documentation
    // is not malicious just because it was removed alongside the payload
    const matchedChars = c.added.filter((l) => malicious.has(norm(l))).reduce((n, l) => n + norm(l).length, 0);
    const ruleBad = matchedChars >= 30 && !isGenuineAsset(c);
    const isBad = (ruleBad || audited) && !(id in AUDITED_BENIGN);
    // de-duplicate identical changes (cherry-picks and merges repeat the same diff), keep the earliest
    const key = createHash("sha1").update(c.path.split("/").pop() + "\n" + c.added.join("\n")).digest("hex");
    if (seen.has(key)) continue;
    seen.add(key);
    if (ruleBad) byRule++; else if (audited) byAudit++;
    samples.push({ ...c, id, label: isBad ? 1 : 0, campaign: isBad ? campaignFor(c.date) : "none" });
  }
  const missingAudit = Object.keys(AUDITED_MALICIOUS).filter((id) => !samples.some((s) => s.id === id));
  if (missingAudit.length) console.log("audited ids not found (deduplicated into an earlier copy):", missingAudit);

  const pos = samples.filter((s) => s.label === 1);
  console.log("samples:", samples.length, "| malicious:", pos.length, `(rule ${byRule}, audit ${byAudit})`, "| benign:", samples.length - pos.length);
  const byRepo: Record<string, number> = {};
  for (const s of pos) byRepo[`${s.repo} ${s.campaign}`] = (byRepo[`${s.repo} ${s.campaign}`] ?? 0) + 1;
  console.table(byRepo);
  writeFileSync("data/dataset.json", JSON.stringify(samples));
  writeFileSync("data/known-malicious-lines.json", JSON.stringify([...malicious]));
  writeFileSync("data/audit.json", JSON.stringify({ malicious: AUDITED_MALICIOUS, benign: AUDITED_BENIGN }, null, 1));
}

main();
