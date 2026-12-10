import { useEffect, useMemo, useState, type ReactNode } from "react";
import { INCIDENTS, LANDSCAPE, LINKS, MALWARE_GROWTH, type Incident } from "./content";

const BASE = import.meta.env.BASE_URL;

type Item = { id: string; commit: string; date: string; path: string; kind: string; viaMerge: boolean; linesAdded: number;
  score: number; signatureHit: boolean; reasons: string[]; subject: string };
type RepoRow = { repo: string; alerts: number; keywordHits: number; apparentDate: string; backdated: boolean; files: string[] };
type Scan = { repo: string; group: string; threshold: number; durationMs: number; reposScanned?: number; repos?: RepoRow[];
  summary: { changesScanned: number; alerts: number; signatureHits: number; alertsMissedBySignature: number }; items: Item[] };
type M = { precision: number; recall: number; f1: number; fpr: number; prAuc: number; tp: number; fp: number; fn: number; tn: number };
type Results = {
  dataset: { total: number; malicious: number; benign: number; repos: number;
    temporal: { trainSize: number; trainMalicious: number; testSize: number; testMalicious: number } };
  crossValidation: Record<string, M>; temporal: Record<string, M>;
  prCurve: Record<string, { precision: number; recall: number }[]>;
  importance: { key: string; family: string; label: string; importance: number }[];
};
type IndexEntry = { file: string; repo: string; group: string; alerts: number; scanned: number };
type Index = { scans: IndexEntry[]; timeline: { month: string; incident: number; personal: number }[];
  byKind: { kind: string; n: number }[]; detection: { modelOnly: number; keywordToo: number } };

const MODEL_NAMES: Record<string, string> = {
  randomForest: "Random Forest (proposed)", randomForestNoProvenance: "Random Forest, no provenance",
  decisionTree: "Decision Tree", signatureScan: "Keyword signature scan",
};
const ORDER = ["randomForest", "randomForestNoProvenance", "decisionTree", "signatureScan"];
const FAMILY: Record<string, { bar: string; dot: string; name: string }> = {
  capability: { bar: "bg-rose-500", dot: "bg-rose-500", name: "Capability: what it lets an attacker do" },
  concealment: { bar: "bg-amber-500", dot: "bg-amber-500", name: "Concealment: how it hides" },
  provenance: { bar: "bg-slate-400", dot: "bg-slate-400", name: "Provenance: how it arrived" },
};

// ---------------------------------------------------------------- routing (hash based, works on GitHub Pages)
function useRoute() {
  const get = () => (location.hash.replace(/^#\/?/, "") || "overview");
  const [route, setRoute] = useState(get);
  useEffect(() => { const f = () => { setRoute(get()); window.scrollTo(0, 0); }; addEventListener("hashchange", f); return () => removeEventListener("hashchange", f); }, []);
  return route;
}
const go = (r: string) => { location.hash = `/${r}`; };

// ---------------------------------------------------------------- small building blocks
function Card({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <div className={`rounded-xl border border-slate-200 bg-white p-4 shadow-sm ${className}`}>{children}</div>;
}
function Kpi({ label, value, note, tone = "slate" }: { label: string; value: ReactNode; note?: string; tone?: "slate" | "rose" | "emerald" }) {
  const c = tone === "rose" ? "text-rose-600" : tone === "emerald" ? "text-emerald-600" : "text-slate-900";
  return (
    <Card className="p-4">
      <div className="text-xs font-semibold uppercase tracking-wider text-slate-500">{label}</div>
      <div className={`mt-1 text-2xl font-bold tabular-nums ${c}`}>{value}</div>
      {note && <div className="mt-1 text-sm text-slate-500">{note}</div>}
    </Card>
  );
}
const back = () => (history.length > 1 ? history.back() : go("overview"));
function BackButton({ dark = false }: { dark?: boolean }) {
  return (
    <button onClick={back} aria-label="Go back"
      className={`mb-3 inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-sm font-medium transition ${dark ? "text-slate-300 hover:bg-white/10 hover:text-white" : "bg-white text-slate-600 ring-1 ring-slate-200 hover:bg-slate-50 hover:text-slate-900"}`}>
      <svg viewBox="0 0 24 24" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth={2.2} strokeLinecap="round" strokeLinejoin="round"><path d="M15 18l-6-6 6-6" /></svg>
      Back
    </button>
  );
}
function PageHeader({ eyebrow, title, children }: { eyebrow: string; title: string; children?: ReactNode }) {
  return (
    <div className="mb-5">
      <BackButton />
      <div className="text-sm font-semibold uppercase tracking-wider text-rose-600">{eyebrow}</div>
      <h1 className="mt-1 text-2xl font-bold tracking-tight text-slate-900 md:text-3xl">{title}</h1>
      {children && <div className="mt-2 max-w-3xl text-base leading-relaxed text-slate-600">{children}</div>}
    </div>
  );
}
function Chip({ children, tone = "slate" }: { children: ReactNode; tone?: "slate" | "rose" | "amber" | "emerald" }) {
  const t = { slate: "bg-slate-100 text-slate-700", rose: "bg-rose-50 text-rose-700", amber: "bg-amber-50 text-amber-800", emerald: "bg-emerald-50 text-emerald-700" }[tone];
  return <span className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium ${t}`}>{children}</span>;
}
const scoreTone = (s: number) => (s >= 0.8 ? "bg-rose-600 text-white" : s >= 0.5 ? "bg-amber-500 text-white" : "bg-slate-200 text-slate-700");

// ---------------------------------------------------------------- data hooks
function useJson<T>(file: string | null) {
  const [data, setData] = useState<T | null>(null);
  useEffect(() => { if (!file) return; setData(null); fetch(`${BASE}data/${file}`).then((r) => r.json()).then(setData).catch(() => setData(null)); }, [file]);
  return data;
}

// ---------------------------------------------------------------- alert list
function AlertCard({ item }: { item: Item }) {
  return (
    <div className="rounded-xl border border-slate-200 bg-white p-4 transition hover:border-slate-300 hover:shadow-sm">
      <div className="flex items-start gap-3">
        <span className={`rounded-lg px-2 py-1 text-sm font-bold tabular-nums ${scoreTone(item.score)}`}>{item.score.toFixed(2)}</span>
        <div className="min-w-0 flex-1">
          <div className="truncate font-mono text-sm font-semibold text-slate-900">{item.path}</div>
          <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-slate-500">
            <span>{item.date.slice(0, 10)}</span><span className="font-mono">{item.commit}</span>
            {item.viaMerge && <Chip>via merge</Chip>}
            {item.signatureHit ? <Chip tone="emerald">keyword scan: hit</Chip> : <Chip tone="rose">keyword scan: missed</Chip>}
          </div>
          <div className="mt-1 truncate text-xs text-slate-400">{item.subject}</div>
        </div>
      </div>
      {item.reasons.length > 0 && (
        <ul className="mt-3 grid gap-1 text-sm text-slate-700 md:grid-cols-2">
          {item.reasons.map((r) => <li key={r} className="flex gap-2"><span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-rose-500" />{r}</li>)}
        </ul>
      )}
    </div>
  );
}

function RepoTable({ rows, scanned }: { rows: RepoRow[]; scanned: number }) {
  const [all, setAll] = useState(false);
  const shown = all ? rows : rows.slice(0, 12);
  return (
    <Card className="overflow-x-auto">
      <h2 className="text-lg font-semibold text-slate-900">Infected repositories</h2>
      <p className="mb-3 text-sm text-slate-500">{rows.length} of {scanned} repositories scanned. "Dated" is the date written on the malicious commit; red means it was forged to look older.</p>
      <table className="w-full min-w-[560px] text-sm">
        <thead><tr className="border-b border-slate-200 text-left text-slate-500">
          <th className="py-2 font-medium">Repository</th><th className="py-2 font-medium">Hiding places</th>
          <th className="py-2 text-right font-medium">Dated</th><th className="py-2 text-right font-medium">Alerts</th><th className="py-2 text-right font-medium">Keyword scan</th>
        </tr></thead>
        <tbody>{shown.map((r) => (
          <tr key={r.repo} className="border-b border-slate-100">
            <td className="py-2 font-mono text-[13px] text-slate-900">{r.repo}</td>
            <td className="py-2 text-slate-600">{r.files.join(", ")}</td>
            <td className={`py-2 text-right tabular-nums ${r.backdated ? "font-semibold text-rose-600" : "text-slate-600"}`}>{r.apparentDate}</td>
            <td className="py-2 text-right font-semibold tabular-nums">{r.alerts}</td>
            <td className="py-2 text-right tabular-nums text-slate-500">{r.keywordHits}</td>
          </tr>))}</tbody>
      </table>
      {rows.length > 12 && <button onClick={() => setAll(!all)} className="mt-3 text-sm font-medium text-slate-900 underline decoration-slate-300 underline-offset-4">{all ? "Show fewer" : `Show all ${rows.length}`}</button>}
    </Card>
  );
}

function ScanPanel({ file, limit = 50 }: { file: string; limit?: number }) {
  const scan = useJson<Scan>(file);
  if (!scan) return <div className="h-40 animate-pulse rounded-2xl bg-slate-100" />;
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Kpi label="Changes scanned" value={scan.summary.changesScanned} note={scan.durationMs < 1000 ? `in ${scan.durationMs} ms` : `in ${(scan.durationMs / 1000).toFixed(1)} s`} />
        <Kpi label="Alerts" value={scan.summary.alerts} note={`score ≥ ${scan.threshold}`} tone="rose" />
        <Kpi label="Keyword scan hits" value={scan.summary.signatureHits} note="conventional tool" />
        <Kpi label="Found only by the model" value={scan.summary.alertsMissedBySignature} note="keyword scan missed these" tone="emerald" />
      </div>
      {scan.repos && <RepoTable rows={scan.repos} scanned={scan.reposScanned ?? 0} />}
      <div className="space-y-3">{scan.items.slice(0, limit).map((i) => <AlertCard key={i.id} item={i} />)}</div>
      {scan.items.length > limit && <p className="text-center text-sm text-slate-500">Showing the {limit} highest-scoring of {scan.items.length} alerts.</p>}
    </div>
  );
}


// ---------------------------------------------------------------- charts
const fmtK = (n: number) => (n >= 1e6 ? `${(n / 1e6).toFixed(2)}M` : n >= 1e3 ? `${Math.round(n / 1e3)}k` : `${n}`);

function GrowthChart() {
  const d = MALWARE_GROWTH.yearly, max = Math.max(...d.map((x) => x.value));
  const [hover, setHover] = useState<number | null>(null);
  return (
    <div>
      <div className="flex h-56 items-end gap-3 border-b border-slate-200 pb-0">
        {d.map((x, i) => (
          <div key={x.label} className="group relative flex h-full flex-1 flex-col justify-end" onMouseEnter={() => setHover(i)} onMouseLeave={() => setHover(null)}>
            <div className="mb-1 text-center text-sm font-bold tabular-nums text-slate-900">{fmtK(x.value)}</div>
            <div className={`rounded-t-lg transition ${i === 0 ? "bg-rose-200" : "bg-rose-500"} ${hover === i ? "opacity-80" : ""}`} style={{ height: `${(x.value / max) * 80}%` }} />
            {hover === i && <div className="absolute bottom-full left-1/2 z-10 mb-2 w-48 -translate-x-1/2 rounded-lg bg-slate-900 p-2 text-xs text-white shadow-lg">{x.note}</div>}
          </div>
        ))}
      </div>
      <div className="mt-2 flex gap-3">{d.map((x) => <div key={x.label} className="flex-1 text-center text-xs font-medium text-slate-500">{x.label}</div>)}</div>
    </div>
  );
}

function MalwareTrend() {
  return (
    <Card>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">Malware is now the order of the day</h2>
          <p className="text-sm text-slate-500">New malicious open-source packages found each year</p>
        </div>
        <div className="flex gap-5">
          <div><div className="text-2xl font-bold text-rose-600">{MALWARE_GROWTH.cumulative}</div><div className="text-xs text-slate-500">found since 2019</div></div>
          <div><div className="text-2xl font-bold text-slate-900">{MALWARE_GROWTH.npmShare}</div><div className="text-xs text-slate-500">of 2025's on npm</div></div>
        </div>
      </div>
      <div className="mt-5"><GrowthChart /></div>
      <p className="mt-4 text-xs leading-relaxed text-slate-500">
        More new malware was found in 2025 alone than in 2019 to 2022 combined, nearly four times over. npm is the registry JavaScript developers
        use every day. Sources:{" "}
        {MALWARE_GROWTH.sources.map((s, i) => <span key={s.url}>{i > 0 && ", "}<a href={s.url} target="_blank" rel="noreferrer" className="underline decoration-slate-300 underline-offset-2 hover:text-slate-900">{s.label}</a></span>)}.
        Reporting periods differ slightly between editions.
      </p>
    </Card>
  );
}

function monthsBetween(a: string, b: string) {
  const out: string[] = []; let [y, m] = a.split("-").map(Number); const [by, bm] = b.split("-").map(Number);
  while (y < by || (y === by && m <= bm)) { out.push(`${y}-${String(m).padStart(2, "0")}`); m++; if (m > 12) { m = 1; y++; } }
  return out;
}
const MONTH = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

function TimelineChart({ data }: { data: Index["timeline"] }) {
  if (!data.length) return null;
  const months = monthsBetween(data[0].month, data[data.length - 1].month);
  const by = Object.fromEntries(data.map((d) => [d.month, d]));
  const max = Math.max(...data.map((d) => d.incident + d.personal));
  return (
    <Card>
      <h2 className="text-lg font-semibold text-slate-900">When the malware arrived</h2>
      <p className="text-sm text-slate-500">Flagged changes per month across the repositories on this site</p>
      <div className="mt-5 flex h-48 items-end gap-3 border-b border-slate-200">
        {months.map((m) => { const d = by[m] ?? { incident: 0, personal: 0 }; const t = d.incident + d.personal; return (
          <div key={m} className="flex h-full flex-1 flex-col justify-end">
            {t > 0 && <div className="mb-1 text-center text-sm font-bold tabular-nums text-slate-900">{t}</div>}
            <div className="flex flex-col overflow-hidden rounded-t-md" style={{ height: `${(t / max) * 80}%` }}>
              <div className="bg-amber-400" style={{ flex: d.personal }} /><div className="bg-rose-500" style={{ flex: d.incident }} />
            </div>
          </div>); })}
      </div>
      <div className="mt-2 flex gap-3">{months.map((m) => <div key={m} className="flex-1 text-center text-xs font-medium text-slate-500">{MONTH[Number(m.slice(5)) - 1]}</div>)}</div>
      <div className="mt-4 flex flex-wrap gap-4 text-xs text-slate-600">
        <span className="flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-sm bg-rose-500" />Platform A</span>
        <span className="flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-sm bg-amber-400" />My personal projects</span>
        <span className="text-slate-400">Commits with forged earlier dates are left out.</span>
      </div>
    </Card>
  );
}

function HidingPlaces({ data, detection }: { data: Index["byKind"]; detection: Index["detection"] }) {
  const max = Math.max(...data.map((d) => d.n)); const tot = detection.modelOnly + detection.keywordToo;
  return (
    <Card>
      <h2 className="text-lg font-semibold text-slate-900">Where it hid</h2>
      <p className="mb-4 text-sm text-slate-500">Flagged changes by type of file</p>
      <div className="space-y-3">{data.map((d) => (
        <div key={d.kind}>
          <div className="flex justify-between text-sm"><span className="text-slate-700">{d.kind}</span><span className="font-semibold tabular-nums text-slate-900">{d.n}</span></div>
          <div className="mt-1 h-2.5 rounded-full bg-slate-100"><div className="h-2.5 rounded-full bg-slate-800" style={{ width: `${(d.n / max) * 100}%` }} /></div>
        </div>))}
      </div>
      <div className="mt-5 rounded-lg bg-emerald-50 p-3 text-sm text-emerald-900">
        <span className="font-bold">{Math.round((detection.modelOnly / tot) * 100)}%</span> of these ({detection.modelOnly} of {tot}) were
        missed by the keyword scanner and found only by Toolchain Guard.
      </div>
    </Card>
  );
}

// ---------------------------------------------------------------- pages
function Overview({ results, idx }: { results: Results | null; idx: Index | null }) {
  const rf = results?.temporal.randomForest, sig = results?.temporal.signatureScan;
  const n = rf ? rf.tp + rf.fn : 0;
  return (
    <>
      <div className="relative mb-5 overflow-hidden rounded-2xl bg-slate-950 px-6 py-7 text-white md:px-8">
        <div className="absolute -right-24 -top-24 h-72 w-72 rounded-full bg-rose-600/30 blur-3xl" />
        <div className="absolute -bottom-24 left-1/3 h-72 w-72 rounded-full bg-amber-500/20 blur-3xl" />
        <div className="relative max-w-3xl">
          <Chip tone="rose">Research prototype · MIT 8212 seminar</Chip>
          <h1 className="mt-3 text-3xl font-bold leading-tight tracking-tight md:text-4xl">Malware is hiding in the tools developers use to build software.</h1>
          <p className="mt-3 text-base leading-relaxed text-slate-300">
            Attackers slip code into build settings, editor settings and fake font files, so it runs the moment a developer builds or opens a
            project, and it keeps copying itself into other repositories. Toolchain Guard reads a repository's history and explains, in plain
            English, which changes look malicious and why.
          </p>
          <div className="mt-5 flex flex-wrap gap-2.5">
            <a href="#/incidents/platform-a" className="rounded-xl bg-white px-4 py-2.5 text-sm font-semibold text-slate-900 hover:bg-slate-100">See the incidents</a>
            <a href="#/model" className="rounded-xl bg-white/10 px-4 py-2.5 text-sm font-semibold text-white ring-1 ring-white/20 hover:bg-white/20">How well it works</a>
            <a href={LINKS.github} target="_blank" rel="noreferrer" className="rounded-xl bg-white/10 px-4 py-2.5 text-sm font-semibold text-white ring-1 ring-white/20 hover:bg-white/20">Source code on GitHub</a>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Kpi label="Changes analysed" value={results?.dataset.total ?? "…"} note={`${results?.dataset.repos ?? "…"} repositories`} />
        <Kpi label="Malicious changes" value={results?.dataset.malicious ?? "…"} note="from real clean-ups" tone="rose" />
        <Kpi label="Unseen attack caught" value={rf ? `${rf.tp} / ${n}` : "…"} note={`with ${rf?.fp ?? "…"} false alarm`} tone="emerald" />
        <Kpi label="Keyword scanner" value={sig ? `${sig.tp} / ${n}` : "…"} note="same test, conventional tool" />
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <h2 className="text-lg font-semibold text-slate-900">Why this matters</h2>
          <p className="mt-2 leading-relaxed text-slate-600">
            Over 50 developers I know, junior and senior, have been caught by this same infection: at fintech companies, on other product
            teams and on a CRM platform. It rewrites commits and travels through merges, so it reappears in projects nobody is working on.
            Teams end up adding strict branch rules and rotating passwords, tokens, SSH and GPG keys again and again. Newer worms even wipe
            the developer's files.
          </p>
          <div className="mt-5 grid gap-3 sm:grid-cols-2">
            {LANDSCAPE.slice(0, 4).map((t) => (
              <a key={t.name} href="#/landscape" className="rounded-xl border border-slate-200 p-4 hover:border-slate-300 hover:bg-slate-50">
                <div className="flex items-center justify-between"><span className="font-semibold text-slate-900">{t.name}</span><span className="text-xs text-slate-500">{t.when}</span></div>
                <div className="mt-1 text-sm font-medium text-rose-600">{t.scale}</div>
              </a>
            ))}
          </div>
        </Card>
        <Card>
          <h2 className="text-lg font-semibold text-slate-900">Unseen-campaign test</h2>
          <p className="mt-1 text-sm text-slate-500">Trained on the June wave only, tested on September's attacks.</p>
          <div className="mt-5 space-y-4">
            {rf && sig && [["Toolchain Guard", rf.tp, "bg-emerald-500"], ["Keyword scanner", sig.tp, "bg-slate-400"]].map(([name, v, c]) => (
              <div key={name as string}>
                <div className="flex justify-between text-sm"><span className="font-medium text-slate-700">{name}</span><span className="tabular-nums text-slate-500">{v} of {n}</span></div>
                <div className="mt-1.5 h-3 rounded-full bg-slate-100"><div className={`h-3 rounded-full ${c}`} style={{ width: `${((v as number) / n) * 100}%` }} /></div>
              </div>
            ))}
          </div>
          <p className="mt-5 text-sm leading-relaxed text-slate-600">Every alert names the file, the commit and the behaviour that triggered it.</p>
        </Card>
      </div>

      <div className="mt-4"><MalwareTrend /></div>
      {idx && <div className="mt-4 grid gap-4 lg:grid-cols-2"><TimelineChart data={idx.timeline} /><HidingPlaces data={idx.byKind} detection={idx.detection} /></div>}

      <h2 className="mb-3 mt-6 text-lg font-semibold text-slate-900">Incidents investigated</h2>
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        {INCIDENTS.map((inc) => (
          <a key={inc.id} href={`#/incidents/${inc.id}`} className="group rounded-2xl border border-slate-200 bg-white p-5 shadow-sm transition hover:-translate-y-0.5 hover:shadow-md">
            <div className="text-xs font-medium text-slate-500">{inc.period}</div>
            <div className="mt-1 text-lg font-semibold text-slate-900 group-hover:text-rose-600">{inc.title}</div>
            <div className="mt-1 text-sm text-slate-600">{inc.subtitle}</div>
            <div className="mt-3 flex flex-wrap gap-1.5">{inc.techniques.slice(0, 3).map((t) => <Chip key={t}>{t}</Chip>)}</div>
          </a>
        ))}
      </div>
    </>
  );
}

function IncidentPage({ inc, index }: { inc: Incident; index: IndexEntry[] }) {
  const [repo, setRepo] = useState(inc.scans[0]);
  useEffect(() => setRepo(inc.scans[0]), [inc.id]);
  const entry = index.find((e) => e.repo === repo);
  return (
    <>
      <PageHeader eyebrow={`Incident · ${inc.period}`} title={inc.title}>{inc.subtitle}</PageHeader>
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">{inc.stats.map((s) => <Kpi key={s.label} label={s.label} value={s.value} />)}</div>
      <div className="mt-4 grid gap-4 lg:grid-cols-5">
        <Card className="lg:col-span-3">
          <h2 className="text-lg font-semibold text-slate-900">What happened</h2>
          <p className="mt-2 leading-relaxed text-slate-600">{inc.summary}</p>
          <div className="mt-4 flex flex-wrap gap-2">{inc.techniques.map((t) => <Chip key={t} tone="amber">{t}</Chip>)}</div>
        </Card>
        <Card className="lg:col-span-2">
          <h2 className="text-lg font-semibold text-slate-900">Timeline</h2>
          <ol className="mt-4 space-y-4 border-l-2 border-slate-200 pl-5">
            {inc.timeline.map((t) => (
              <li key={t.date} className="relative">
                <span className="absolute -left-[27px] top-1.5 h-3 w-3 rounded-full border-2 border-white bg-rose-500 ring-2 ring-rose-100" />
                <div className="text-xs font-semibold uppercase tracking-wider text-slate-500">{t.date}</div>
                <div className="mt-0.5 text-sm leading-relaxed text-slate-700">{t.text}</div>
              </li>
            ))}
          </ol>
        </Card>
      </div>
      <div className="mb-3 mt-6 flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-xl font-semibold text-slate-900">What Toolchain Guard flagged</h2>
        {inc.scans.length > 1 && (
          <div className="flex rounded-xl bg-slate-100 p-1">
            {inc.scans.map((s) => (
              <button key={s} onClick={() => setRepo(s)} className={`rounded-lg px-3 py-1.5 text-sm font-medium ${repo === s ? "bg-white text-slate-900 shadow-sm" : "text-slate-500 hover:text-slate-800"}`}>
                {s.replace(/^platform-a-/, "")}
              </button>
            ))}
          </div>
        )}
      </div>
      {entry ? <ScanPanel file={entry.file} /> : <p className="text-slate-500">No scan report.</p>}
    </>
  );
}

function MetricsTable({ rows, title, caption }: { rows: Record<string, M>; title: string; caption: string }) {
  return (
    <Card className="overflow-x-auto">
      <h2 className="text-lg font-semibold text-slate-900">{title}</h2>
      <p className="mb-4 text-sm text-slate-500">{caption}</p>
      <table className="w-full min-w-[560px] text-sm">
        <thead><tr className="border-b border-slate-200 text-left text-slate-500">
          <th className="py-2 font-medium">Model</th>
          {["Precision", "Recall", "F1", "PR-AUC", "False alarms", "Missed"].map((h) => <th key={h} className="py-2 text-right font-medium">{h}</th>)}
        </tr></thead>
        <tbody>
          {ORDER.map((k) => { const m = rows[k]; return (
            <tr key={k} className={`border-b border-slate-100 ${k === "randomForest" ? "bg-emerald-50/60 font-semibold text-slate-900" : "text-slate-700"}`}>
              <td className="py-2.5 pl-2">{MODEL_NAMES[k]}</td>
              {[m.precision, m.recall, m.f1, m.prAuc].map((v, i) => <td key={i} className="py-2.5 text-right tabular-nums">{v.toFixed(2)}</td>)}
              <td className="py-2.5 text-right tabular-nums">{m.fp}</td><td className="py-2.5 pr-2 text-right tabular-nums">{m.fn}</td>
            </tr>); })}
        </tbody>
      </table>
    </Card>
  );
}

function PrCurve({ pts, sig }: { pts: Record<string, { precision: number; recall: number }[]>; sig: M }) {
  const W = 420, H = 260, P = 36;
  const x = (r: number) => P + r * (W - P - 12), y = (p: number) => H - P - p * (H - P - 12);
  const line = (k: string) => [...pts[k]].sort((a, b) => a.recall - b.recall).map((p, i) => `${i ? "L" : "M"}${x(p.recall)},${y(p.precision)}`).join(" ");
  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="w-full">
      {[0, 0.25, 0.5, 0.75, 1].map((t) => (
        <g key={t}><line x1={x(0)} x2={x(1)} y1={y(t)} y2={y(t)} className="stroke-slate-100" />
          <text x={P - 6} y={y(t) + 4} textAnchor="end" className="fill-slate-400 text-[10px]">{t}</text>
          <text x={x(t)} y={H - P + 16} textAnchor="middle" className="fill-slate-400 text-[10px]">{t}</text></g>
      ))}
      <text x={x(0.5)} y={H - 4} textAnchor="middle" className="fill-slate-500 text-[11px]">Recall</text>
      <path d={line("decisionTree")} className="fill-none stroke-slate-400" strokeWidth={2} strokeDasharray="5 4" />
      <path d={line("randomForest")} className="fill-none stroke-emerald-500" strokeWidth={2.5} />
      <rect x={x(sig.recall) - 5} y={y(sig.precision) - 5} width={10} height={10} className="fill-slate-700" />
      <g className="text-[11px]">
        <line x1={P + 10} x2={P + 30} y1={y(0.3)} y2={y(0.3)} className="stroke-emerald-500" strokeWidth={2.5} /><text x={P + 36} y={y(0.3) + 4} className="fill-slate-600">Random Forest</text>
        <line x1={P + 10} x2={P + 30} y1={y(0.2)} y2={y(0.2)} className="stroke-slate-400" strokeWidth={2} strokeDasharray="5 4" /><text x={P + 36} y={y(0.2) + 4} className="fill-slate-600">Decision Tree</text>
        <rect x={P + 15} y={y(0.1) - 5} width={10} height={10} className="fill-slate-700" /><text x={P + 36} y={y(0.1) + 4} className="fill-slate-600">Keyword scan</text>
      </g>
    </svg>
  );
}

function ModelPage({ results }: { results: Results | null }) {
  if (!results) return <div className="h-64 animate-pulse rounded-2xl bg-slate-100" />;
  const d = results.dataset, top = results.importance.slice(0, 12), max = Math.max(...top.map((t) => t.importance));
  const fam: Record<string, number> = {};
  results.importance.forEach((i) => (fam[i.family] = (fam[i.family] ?? 0) + Math.max(i.importance, 0)));
  const tot = Object.values(fam).reduce((a, b) => a + b, 0);
  return (
    <>
      <PageHeader eyebrow="Model evaluation" title="How well does it work?">
        Tested two ways: cross-validation, where every change is scored by a model that never saw it, and a harder unseen-campaign test,
        where the model is trained on the first attack wave and tested on the second.
      </PageHeader>
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Kpi label="Labelled changes" value={d.total} note={`${d.repos} repositories`} />
        <Kpi label="Malicious" value={d.malicious} note={`${((d.malicious / d.total) * 100).toFixed(0)}% of all changes`} tone="rose" />
        <Kpi label="Unseen-campaign recall" value={results.temporal.randomForest.recall.toFixed(2)} note="keyword scan: 0.52" tone="emerald" />
        <Kpi label="False-alarm rate" value={`${(results.temporal.randomForest.fpr * 100).toFixed(1)}%`} note="unseen-campaign test" />
      </div>
      <div className="mt-4 space-y-4">
        <MetricsTable rows={results.temporal} title="Unseen campaign (temporal split)"
          caption={`Trained on ${d.temporal.trainSize} changes before 1 August 2026 (${d.temporal.trainMalicious} malicious), tested on ${d.temporal.testSize} later changes (${d.temporal.testMalicious} malicious).`} />
        <MetricsTable rows={results.crossValidation} title="Cross-validation" caption="Stratified 5-fold, repeated with 3 seeds, scores averaged." />
        <div className="grid gap-4 lg:grid-cols-5">
          <Card className="lg:col-span-3">
            <h2 className="text-lg font-semibold text-slate-900">What the model relies on</h2>
            <p className="mb-5 text-sm text-slate-500">Top 12 features by Random Forest importance</p>
            <div className="space-y-3">
              {top.map((t) => (
                <div key={t.key}>
                  <div className="flex justify-between gap-4 text-sm"><span className="text-slate-700">{t.label}</span><span className="tabular-nums text-slate-400">{t.importance.toFixed(3)}</span></div>
                  <div className="mt-1 h-2 rounded-full bg-slate-100"><div className={`h-2 rounded-full ${FAMILY[t.family].bar}`} style={{ width: `${(t.importance / max) * 100}%` }} /></div>
                </div>
              ))}
            </div>
          </Card>
          <div className="space-y-4 lg:col-span-2">
            <Card>
              <h2 className="text-lg font-semibold text-slate-900">Feature families</h2>
              <div className="mt-4 flex h-3 overflow-hidden rounded-full">{Object.entries(fam).map(([f, v]) => <div key={f} className={FAMILY[f].bar} style={{ width: `${(v / tot) * 100}%` }} />)}</div>
              <ul className="mt-4 space-y-2 text-sm">{Object.entries(fam).map(([f, v]) => (
                <li key={f} className="flex items-center justify-between gap-3"><span className="flex items-center gap-2 text-slate-700"><span className={`h-2.5 w-2.5 rounded-full ${FAMILY[f].dot}`} />{FAMILY[f].name}</span><span className="tabular-nums font-semibold text-slate-900">{Math.round((v / tot) * 100)}%</span></li>
              ))}</ul>
            </Card>
            <Card>
              <h2 className="text-lg font-semibold text-slate-900">Precision-recall curve</h2>
              <p className="mb-2 text-sm text-slate-500">Cross-validation, out-of-fold scores</p>
              <PrCurve pts={results.prCurve} sig={results.crossValidation.signatureScan} />
            </Card>
          </div>
        </div>
      </div>
    </>
  );
}

function ScansPage({ index }: { index: IndexEntry[] }) {
  const [file, setFile] = useState<string>("");
  useEffect(() => { if (!file && index.length) setFile(index.find((e) => e.repo === "platform-a-backend")?.file ?? index[0].file); }, [index]);
  const groups = useMemo(() => [["incident", "Platform A"], ["personal", "My projects"]] as const, []);
  return (
    <>
      <PageHeader eyebrow="Repository scans" title="Every alert, explained">
        Toolchain Guard scored every change to build, editor, ignore and asset files in each repository's history. Malware text is never shown.
      </PageHeader>
      <div className="grid gap-4 lg:grid-cols-4">
        <Card className="h-fit p-3 lg:sticky lg:top-6">
          {groups.map(([g, name]) => (
            <div key={g} className="mb-2">
              <div className="px-3 pb-1 pt-2 text-xs font-semibold uppercase tracking-wider text-slate-400">{name}</div>
              {index.filter((e) => e.group === g).map((e) => (
                <button key={e.file} onClick={() => setFile(e.file)} className={`flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-sm ${file === e.file ? "bg-slate-900 text-white" : "text-slate-700 hover:bg-slate-100"}`}>
                  <span className="truncate">{e.repo}</span><span className={`ml-2 rounded-full px-2 text-xs ${file === e.file ? "bg-white/20" : "bg-rose-50 text-rose-700"}`}>{e.alerts}</span>
                </button>
              ))}
            </div>
          ))}
        </Card>
        <div className="lg:col-span-3">{file && <ScanPanel file={file} />}</div>
      </div>
    </>
  );
}

function LandscapePage() {
  return (
    <>
      <PageHeader eyebrow="Threat landscape" title="Not one company's problem">
        Since 2025, attacks on developers have grown from one-off incidents into self-spreading campaigns. Each card links to its public source.
      </PageHeader>
      <div className="mb-4"><MalwareTrend /></div>
      <div className="grid gap-4 md:grid-cols-2">
        {LANDSCAPE.map((t) => (
          <Card key={t.name}>
            <div className="flex items-center justify-between"><h2 className="text-lg font-semibold text-slate-900">{t.name}</h2><Chip>{t.when}</Chip></div>
            <div className="mt-2 text-2xl font-bold text-rose-600">{t.scale}</div>
            <p className="mt-3 leading-relaxed text-slate-600">{t.text}</p>
            <a href={t.url} target="_blank" rel="noreferrer" className="mt-4 inline-block text-sm font-medium text-slate-900 underline decoration-slate-300 underline-offset-4 hover:decoration-slate-900">Source: {t.source}</a>
          </Card>
        ))}
      </div>
    </>
  );
}

function HowPage() {
  const steps = [
    ["Read history", "Reads every change to build, editor, ignore and asset files across all branches, comparing merges with their first parent. Nothing is ever run."],
    ["Describe each change", "Turns each change into 23 plain-meaning features: what it lets an attacker do, how it hides, and how it arrived."],
    ["Score", "A Random Forest of 100 decision trees votes on how likely the change is to be malicious."],
    ["Explain", "Each alert lists the behaviours that fired, such as 'runs automatically when the project is opened'."],
  ];
  return (
    <>
      <PageHeader eyebrow="How it works" title="From git history to an explained alert">
        Built in TypeScript on Node.js, trained on real clean-up commits instead of hand labels, and evaluated on an attack wave it never saw.
      </PageHeader>
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
        {steps.map(([t, d], i) => (
          <Card key={t}><div className="flex h-9 w-9 items-center justify-center rounded-xl bg-slate-900 font-bold text-white">{i + 1}</div>
            <h2 className="mt-4 font-semibold text-slate-900">{t}</h2><p className="mt-1 text-sm leading-relaxed text-slate-600">{d}</p></Card>
        ))}
      </div>
      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <Card><h2 className="text-lg font-semibold text-slate-900">How the attack works</h2><img src={`${BASE}img/attack.png`} alt="Attack chain diagram" className="mt-4 w-full" /></Card>
        <Card><h2 className="text-lg font-semibold text-slate-900">System architecture</h2><img src={`${BASE}img/architecture.png`} alt="Architecture diagram" className="mx-auto mt-4 max-h-[520px]" /></Card>
      </div>
      <Card className="mt-6">
        <h2 className="text-lg font-semibold text-slate-900">Run it on your own repository</h2>
        <pre className="mt-4 overflow-x-auto rounded-xl bg-slate-950 p-5 text-sm leading-relaxed text-slate-100">{`git clone ${LINKS.github}.git
cd toolchain-guard && npm install
npx tsx src/scan.ts /path/to/your/repo     # writes reports/scan-<repo>.json
cd dashboard && npm install && npm run dev  # open the dashboard`}</pre>
        <p className="mt-3 text-sm text-slate-500">The trained model is included. Retraining needs your own labelled repositories (see the README).</p>
      </Card>
    </>
  );
}

// ---------------------------------------------------------------- layout
const NAV = [
  { id: "overview", label: "Overview", icon: "M3 12l9-9 9 9M5 10v10h14V10" },
  { id: "scans", label: "Repository scans", icon: "M4 6h16M4 12h16M4 18h10" },
  { id: "model", label: "Model evaluation", icon: "M4 20V10M10 20V4M16 20v-7M22 20H2" },
  { id: "landscape", label: "Threat landscape", icon: "M12 3l9 4v6c0 5-4 8-9 9-5-1-9-4-9-9V7z" },
  { id: "how", label: "How it works", icon: "M12 8v4l3 2M12 3a9 9 0 100 18 9 9 0 000-18z" },
];

function Icon({ d }: { d: string }) {
  return <svg viewBox="0 0 24 24" className="h-4 w-4 shrink-0" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round"><path d={d} /></svg>;
}

export default function App() {
  const route = useRoute();
  const results = useJson<Results>("results.json");
  const idx = useJson<Index>("index.json");
  const index = idx?.scans ?? [];
  const [open, setOpen] = useState(false);
  const incident = route.startsWith("incidents/") ? INCIDENTS.find((i) => `incidents/${i.id}` === route) : undefined;

  const link = (id: string, label: ReactNode, icon?: string, sub = false) => {
    const active = route === id;
    return (
      <button key={id} onClick={() => { go(id); setOpen(false); }}
        className={`flex w-full items-center gap-3 rounded-lg px-3 py-2 text-left text-sm transition ${sub ? "pl-9" : ""} ${active ? "bg-white/10 font-semibold text-white" : "text-slate-400 hover:bg-white/5 hover:text-white"}`}>
        {icon && <Icon d={icon} />}<span className="truncate">{label}</span>
      </button>
    );
  };

  const sidebar = (
    <div className="flex h-full flex-col">
      <button onClick={() => go("overview")} className="flex items-center gap-3 px-3 py-2 text-left">
        <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-rose-500 to-amber-500 font-bold text-white">TG</div>
        <div><div className="font-bold text-white">Toolchain Guard</div><div className="text-xs text-slate-400">Explainable malware detection</div></div>
      </button>
      <nav className="mt-4 space-y-0.5">
        {link("overview", "Overview", NAV[0].icon)}
        <div className="px-3 pb-1 pt-5 text-xs font-semibold uppercase tracking-wider text-slate-500">Incidents</div>
        {INCIDENTS.map((i) => link(`incidents/${i.id}`, i.title, undefined, true))}
        <div className="px-3 pb-1 pt-5 text-xs font-semibold uppercase tracking-wider text-slate-500">Analysis</div>
        {NAV.slice(1).map((n) => link(n.id, n.label, n.icon))}
      </nav>
      <div className="mt-auto space-y-2 border-t border-white/10 px-3 pt-4 text-sm">
        <a href={LINKS.github} target="_blank" rel="noreferrer" className="flex items-center gap-2 text-slate-300 hover:text-white">
          <svg viewBox="0 0 24 24" className="h-4 w-4" fill="currentColor"><path d="M12 .5a12 12 0 00-3.8 23.4c.6.1.8-.3.8-.6v-2c-3.3.7-4-1.6-4-1.6-.6-1.4-1.4-1.8-1.4-1.8-1-.7.1-.7.1-.7 1.2.1 1.8 1.2 1.8 1.2 1 1.8 2.8 1.3 3.5 1 0-.8.4-1.3.7-1.6-2.7-.3-5.5-1.3-5.5-6 0-1.2.5-2.3 1.3-3.1-.2-.4-.6-1.6 0-3.2 0 0 1-.3 3.4 1.2a11.5 11.5 0 016 0C17 4.6 18 4.9 18 4.9c.6 1.6.2 2.8.1 3.2.8.8 1.3 1.9 1.3 3.1 0 4.6-2.8 5.6-5.5 5.9.4.4.8 1.1.8 2.2v3.3c0 .3.2.7.8.6A12 12 0 0012 .5z" /></svg>
          Source code
        </a>
        <div className="text-xs leading-relaxed text-slate-500">Goodness Igunma · MIT 8212 seminar, Miva Open University, 2026</div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      <aside className="fixed inset-y-0 left-0 hidden w-64 overflow-y-auto bg-slate-950 p-4 lg:block">{sidebar}</aside>
      <div className="sticky top-0 z-20 flex items-center justify-between bg-slate-950 px-5 py-3 lg:hidden">
        <span className="font-bold text-white">Toolchain Guard</span>
        <button onClick={() => setOpen(!open)} className="rounded-lg p-2 text-slate-300 hover:bg-white/10" aria-label="Menu"><Icon d="M4 6h16M4 12h16M4 18h16" /></button>
      </div>
      {open && <div className="fixed inset-0 z-30 lg:hidden"><div className="absolute inset-0 bg-black/50" onClick={() => setOpen(false)} /><aside className="absolute inset-y-0 left-0 w-72 overflow-y-auto bg-slate-950 p-5">{sidebar}</aside></div>}
      <main className="px-4 py-5 lg:ml-64 lg:px-6 lg:py-6">
        <div className="mx-auto max-w-7xl">
          {route === "overview" && <Overview results={results} idx={idx} />}
          {incident && <IncidentPage inc={incident} index={index} />}
          {route === "scans" && <ScansPage index={index} />}
          {route === "model" && <ModelPage results={results} />}
          {route === "landscape" && <LandscapePage />}
          {route === "how" && <HowPage />}
          {!incident && !["overview", "scans", "model", "landscape", "how"].includes(route) && <Overview results={results} idx={idx} />}
        </div>
      </main>
    </div>
  );
}
