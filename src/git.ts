// Read-only access to git history. Nothing here checks out, builds or runs repository content.
import { execFileSync } from "node:child_process";

export interface FileChange {
  repo: string;
  commit: string;
  parents: number;
  date: string; // ISO committer date
  author: string;
  subject: string;
  filesInCommit: number;
  path: string;
  status: "A" | "M" | "D";
  added: string[];
  removed: string[];
}

// Files that can run code during routine developer actions (build, install, open project),
// plus the files an attacker uses to hide that code.
export const TOOLCHAIN_PATHSPECS = [
  ":(glob)**/*.config.js",
  ":(glob)**/*.config.cjs",
  ":(glob)**/*.config.mjs",
  ":(glob)**/*.config.ts",
  ":(glob)**/.babelrc",
  ":(glob)**/package.json",
  ":(glob)**/.npmrc",
  ":(glob)**/.vscode/*.json",
  ":(glob)**/.gitignore",
  ":(glob)**/app.json",
  ":(glob)**/.husky/*",
  ":(glob)**/public/fonts/*",
  ":(glob)**/assets/fonts/*",
  ":(exclude,glob)**/node_modules/**",
];

const SEP = "\u0001COMMIT\u0001";

function git(repo: string, args: string[]): string {
  return execFileSync("git", ["-C", repo, ...args], {
    encoding: "utf8",
    maxBuffer: 1024 * 1024 * 1024,
  });
}

/**
 * Every change to a toolchain file across all branches. Merge commits are diffed against their
 * first parent, which is how a payload "arrives" on a branch through a merge.
 */
export function readToolchainHistory(repo: string, repoName: string): FileChange[] {
  const out = git(repo, [
    "log",
    "--all",
    "-m",
    "--first-parent",
    "--no-renames",
    "--date=iso-strict",
    `--format=${SEP}%H|%P|%cd|%an|%s`,
    "-p",
    "-U0",
    "--no-color",
    "--text",
    "--",
    ...TOOLCHAIN_PATHSPECS,
  ]);

  // number of files touched per commit (all files, not just toolchain files)
  const counts = new Map<string, number>();
  const stat = git(repo, ["log", "--all", "-m", "--first-parent", `--format=${SEP}%H`, "--name-only"]);
  for (const block of stat.split(SEP).slice(1)) {
    const lines = block.split("\n").filter(Boolean);
    counts.set(lines[0], lines.length - 1);
  }

  const changes: FileChange[] = [];
  for (const block of out.split(SEP).slice(1)) {
    const nl = block.indexOf("\n");
    const header = block.slice(0, nl);
    const [commit, parentStr, date, author, ...subj] = header.split("|");
    const parents = parentStr.trim() ? parentStr.trim().split(" ").length : 0;
    const body = block.slice(nl + 1);
    for (const fileDiff of body.split(/^diff --git /m).slice(1)) {
      const m = fileDiff.match(/^a\/(.+?) b\/(.+?)\n/);
      if (!m) continue;
      const path = m[2];
      const status: FileChange["status"] = /^new file mode/m.test(fileDiff)
        ? "A"
        : /^deleted file mode/m.test(fileDiff)
          ? "D"
          : "M";
      const added: string[] = [];
      const removed: string[] = [];
      for (const line of fileDiff.split("\n")) {
        if (line.startsWith("+++") || line.startsWith("---")) continue;
        if (line.startsWith("+")) added.push(line.slice(1));
        else if (line.startsWith("-")) removed.push(line.slice(1));
      }
      changes.push({
        repo: repoName,
        commit,
        parents,
        date,
        author,
        subject: subj.join("|"),
        filesInCommit: counts.get(commit) ?? 1,
        path,
        status,
        added,
        removed,
      });
    }
  }
  return changes;
}
