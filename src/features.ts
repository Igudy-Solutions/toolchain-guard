// Interpretable features for one toolchain-file change. Every feature has a plain-English meaning so
// that an alert can be explained to a developer without reverse-engineering the payload.
export interface ChangeLike {
  path: string;
  status: "A" | "M" | "D";
  parents: number;
  filesInCommit: number;
  added: string[];
}

export type Family = "capability" | "concealment" | "provenance";
export interface FeatureDef {
  key: string;
  family: Family;
  label: string; // shown in explanations
  fn: (c: ChangeLike, text: string) => number;
}

const count = (text: string, re: RegExp) => (text.match(re) || []).length;

export function fileKind(path: string): "build" | "editor" | "ignore" | "package" | "asset" | "other" {
  const name = path.split("/").pop() || "";
  if (/\.config\.(c|m)?(j|t)s$|^\.babelrc$|^app\.json$/.test(name)) return "build";
  if (/\.vscode\//.test(path)) return "editor";
  if (name === ".gitignore") return "ignore";
  if (name === "package.json" || name === ".npmrc" || /\.husky\//.test(path)) return "package";
  if (/(public|assets)\/fonts\//.test(path)) return "asset";
  return "other";
}

export function isGenuineAsset(path: string, text: string): boolean {
  const head = text.slice(0, 64);
  if (/\.md$/i.test(path)) return true;
  return (
    head.startsWith("wOFF") || head.startsWith("wOF2") || head.startsWith("\u0000\u0001\u0000\u0000") ||
    head.startsWith("OTTO") || /FFTM/.test(head) || head.slice(34, 36) === "LP" || /<\?xml|<svg/.test(head)
  );
}

function entropy(s: string): number {
  if (!s.length) return 0;
  const f = new Map<string, number>();
  for (const ch of s) f.set(ch, (f.get(ch) || 0) + 1);
  let h = 0;
  for (const n of f.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

export const FEATURES: FeatureDef[] = [
  // ---- capability: what the change lets an attacker do ----
  { key: "exec_calls", family: "capability", label: "spawns processes or evaluates code (child_process, exec, eval, Function)",
    fn: (_, t) => count(t, /child_process|\bexecSync?\s*\(|\bspawn(Sync)?\s*\(|\beval\s*\(|new\s+Function\s*\(|\bvm\.run/g) },
  { key: "dynamic_loading", family: "capability", label: "loads modules dynamically (createRequire, require of a variable, import())",
    fn: (_, t) => count(t, /createRequire|require\(\s*[^'"`\s)]|\bimport\s*\(/g) },
  { key: "network_access", family: "capability", label: "reaches the network (http/https, fetch, sockets, curl, wget)",
    fn: (_, t) => count(t, /\brequire\(['"`](https?|net|dgram)['"`]\)|\bfetch\s*\(|\baxios\b|new\s+WebSocket|\bcurl\s|\bwget\s/g) },
  { key: "autorun_on_open", family: "capability", label: "runs automatically when the project is opened in the editor",
    fn: (_, t) => count(t, /"runOn"\s*:\s*"folderOpen"|task\.allowAutomaticTasks"\s*:\s*(true|"on")/g) },
  { key: "editor_launches_node", family: "capability", label: "editor task or launch config executes a Node program or shell command",
    fn: (c, t) => (fileKind(c.path) === "editor" ? count(t, /"type"\s*:\s*"(node|shell|process)"|"program"\s*:|"command"\s*:\s*"node/g) : 0) },
  { key: "lifecycle_script", family: "capability", label: "adds an npm install/prepare lifecycle script",
    fn: (c, t) => (/package\.json$/.test(c.path) ? count(t, /"(preinstall|postinstall|install|prepare|prepublish)"\s*:/g) : 0) },
  { key: "decoding", family: "capability", label: "decodes hidden data (base64, fromCharCode, hex escapes)",
    fn: (_, t) => count(t, /base64|\batob\s*\(|Buffer\.from\s*\(|fromCharCode|\\x[0-9a-fA-F]{2}/g) },
  { key: "host_access", family: "capability", label: "touches the host system (process.env, fs, os, homedir)",
    fn: (_, t) => count(t, /process\.env|\bfs\.\w+|require\(['"`](fs|os)['"`]\)|homedir|\bos\.\w+\(/g) },

  // ---- concealment: how the change hides ----
  { key: "max_line_length", family: "concealment", label: "contains an extremely long line",
    fn: (c) => Math.max(0, ...c.added.map((l) => l.length)) },
  { key: "whitespace_padding", family: "concealment", label: "pushes code off-screen with a long run of spaces",
    fn: (c) => Math.max(0, ...c.added.map((l) => (l.match(/ {20,}|\t{10,}/g) || []).reduce((m, s) => Math.max(m, s.length), 0))) },
  { key: "code_after_closer", family: "concealment", label: "appends code after the config object's closing brace",
    fn: (c) => c.added.filter((l) => /^\s*}\)?;?\s{10,}\S/.test(l)).length },
  { key: "entropy", family: "concealment", label: "high character entropy (obfuscated or packed text)",
    fn: (_, t) => Number(entropy(t.slice(0, 20000)).toFixed(3)) },
  { key: "symbol_ratio", family: "concealment", label: "unusually high proportion of symbols to letters",
    fn: (_, t) => { const s = t.slice(0, 20000).replace(/\s/g, ""); return s.length ? Number(((s.length - (s.match(/[A-Za-z0-9]/g) || []).length) / s.length).toFixed(3)) : 0; } },
  { key: "gitignore_hides_tooling", family: "concealment", label: "hides scripts or tooling files from git status via .gitignore",
    fn: (c) => (fileKind(c.path) === "ignore" ? c.added.filter((l) => /\.(bat|cmd|ps1|sh|vbs|exe|dll)$|\.json$|\.vscode|\.config\.|branch_|temp_/i.test(l.trim())).length : 0) },
  { key: "hidden_terminal", family: "concealment", label: "suppresses the editor terminal or task output",
    fn: (_, t) => count(t, /hideOnStartup|"reveal"\s*:\s*"(never|silent)"|"echo"\s*:\s*false|"showReuseMessage"\s*:\s*false|"close"\s*:\s*true/g) },
  { key: "fake_asset", family: "concealment", label: "file in an asset folder that is not the type its name claims",
    fn: (c, t) => (fileKind(c.path) === "asset" && !isGenuineAsset(c.path, t) ? 1 : 0) },

  // ---- provenance: how the change arrived ----
  { key: "via_merge", family: "provenance", label: "arrived through a merge commit", fn: (c) => (c.parents > 1 ? 1 : 0) },
  { key: "new_file", family: "provenance", label: "creates a new file", fn: (c) => (c.status === "A" ? 1 : 0) },
  { key: "files_in_commit", family: "provenance", label: "number of files touched by the commit", fn: (c) => Math.log2(1 + c.filesInCommit) },
  { key: "lines_added", family: "provenance", label: "number of lines added", fn: (c) => Math.log2(1 + c.added.length) },
  { key: "kind_build", family: "provenance", label: "change to build configuration", fn: (c) => (fileKind(c.path) === "build" ? 1 : 0) },
  { key: "kind_editor", family: "provenance", label: "change to editor configuration", fn: (c) => (fileKind(c.path) === "editor" ? 1 : 0) },
  { key: "kind_ignore", family: "provenance", label: "change to .gitignore", fn: (c) => (fileKind(c.path) === "ignore" ? 1 : 0) },
  { key: "kind_asset", family: "provenance", label: "change to an asset folder", fn: (c) => (fileKind(c.path) === "asset" ? 1 : 0) },
];

export function extract(c: ChangeLike): number[] {
  const text = c.added.join("\n");
  return FEATURES.map((f) => f.fn(c, text));
}

/** Plain-English reasons for an alert: the capability and concealment features that fired. */
export function explain(c: ChangeLike): string[] {
  const text = c.added.join("\n");
  const reasons: string[] = [];
  for (const f of FEATURES) {
    if (f.family === "provenance") continue;
    const v = f.fn(c, text);
    const fired =
      f.key === "max_line_length" ? v > 400 :
      f.key === "whitespace_padding" ? v >= 40 :
      f.key === "entropy" ? v > 5.2 :
      f.key === "symbol_ratio" ? v > 0.45 :
      v > 0;
    if (fired) reasons.push(`${f.label}${["max_line_length", "whitespace_padding"].includes(f.key) ? ` (${v} chars)` : ""}`);
  }
  if (c.parents > 1) reasons.push("arrived through a merge commit");
  return reasons;
}

/** Baseline: the kind of keyword signature scan conventional tooling relies on. */
export function signatureBaseline(c: ChangeLike): 0 | 1 {
  const t = c.added.join("\n");
  return /\beval\s*\(|child_process|base64|\bcurl\s|\bwget\s|new\s+Function\s*\(/.test(t) ? 1 : 0;
}
