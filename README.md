# Toolchain Guard

**Explainable Random Forest detection of hidden malware in software development tools.**

Live dashboard: https://igudy-solutions.github.io/toolchain-guard/

Attackers increasingly hide code in the files that developer tools run automatically: build configuration
(`tailwind.config.js`, `postcss.config.js`, `eslint.config.js`), editor settings (`.vscode/tasks.json` set to run when a
folder opens), fake font files and `.gitignore` hide-lists. The code runs the moment a developer builds or opens the
project, and it spreads through merges and force-pushed commits. This campaign has been publicly reported as PolinRider.

Toolchain Guard reads a repository's git history (it never runs anything from it), turns every change to a toolchain file
into 23 plain-meaning features, scores it with a Random Forest, and explains each alert in plain English.

## Results (789 real changes, 30 repositories)

| Test | Toolchain Guard | Keyword signature scan |
|---|---|---|
| Unseen campaign (trained on June wave, tested on September wave) | 19 of 23 caught, 1 false alarm | 12 of 23 caught |
| Cross-validation F1 | 0.94 | 0.45 |

## Use it

```bash
npm install
npx tsx src/scan.ts /path/to/repo --name my-repo   # writes reports/scan-my-repo.json
cd dashboard && npm install && node sync-data.mjs && npm run dev
```

The trained model is in `models/model.json`. To retrain on your own history, copy `config/repos.example.json` and
`config/audit.example.json` to `repos.json` and `audit.json`, then run `npx tsx src/build-dataset.ts` and
`npx tsx src/train.ts`.

## Privacy

The training data contains code from real, privately owned repositories and real malware, so it is not published.
The dashboard shows only alerts, with no malware text, author names or private commit messages, and the organisation
studied is referred to as Platform A.

## Project layout

- `src/git.ts`: reads toolchain-file changes from git history (merges compared with their first parent)
- `src/features.ts`: the 23 explainable features (capability, concealment, provenance)
- `src/build-dataset.ts`: labels changes from remediation commits
- `src/train.ts`: cross-validation, temporal split, ablation and baselines
- `src/scan.ts`: scans a repository with the trained model
- `dashboard/`: React, TypeScript and Tailwind dashboard

Developed by Goodness Igunma as part of the MIT 8212 seminar, Miva Open University, 2026.
