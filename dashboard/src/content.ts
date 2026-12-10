// Static content for the website: incidents, the wider threat landscape and links.
export const LINKS = {
  github: "https://github.com/Igudy-Solutions/toolchain-guard",
  live: "https://igudy-solutions.github.io/toolchain-guard/",
};

export type Incident = {
  id: string; title: string; subtitle: string; period: string; scans: string[];
  stats: { label: string; value: string }[];
  summary: string;
  timeline: { date: string; text: string }[];
  techniques: string[];
};

export const INCIDENTS: Incident[] = [
  {
    id: "platform-a", title: "Platform A", subtitle: "Multi-tenant SaaS platform of a large company I worked with (name withheld)",
    period: "June to October 2026", scans: ["platform-a-backend", "platform-a-frontend", "platform-a-mobile"],
    stats: [
      { label: "Remediation commits", value: "111" }, { label: "Re-infections via merges", value: "9" },
      { label: "Payload carriers that were merges", value: "18 / 19" }, { label: "Repositories hit", value: "3" },
    ],
    summary: "The case that started this research. Two waves of the same campaign hit the frontend, backend and mobile repositories. Every clean-up on one branch was undone when another, still-infected branch was merged back in.",
    timeline: [
      { date: "Jun 2026", text: "First wave: obfuscated loader appended after a long run of spaces in tailwind.config.js and postcss.config.js; a fake Font Awesome file carrying JavaScript; VS Code tasks set to run on folder open; .gitignore hide-list." },
      { date: "5 Jun 2026", text: "First remediation commit. The team starts removing payloads branch by branch." },
      { date: "Jul to Aug 2026", text: "Payload keeps returning to main through merges from branches that still carried it." },
      { date: "Sep 2026", text: "Second wave (named DEV#POPPER in the commit messages): new loader variants, fake .woff2 and .llf fonts, hidden eslint-check task." },
      { date: "2 Oct 2026", text: "Last remediation commit. Controls added: a supply-chain guard script, pre-commit and pre-push hooks, and a CI security-scan workflow." },
    ],
    techniques: ["Build-config loader", "Fake font payload", "Editor auto-run task", ".gitignore hide-list", "Re-infection through merges"],
  },
  {
    id: "personal", title: "My personal projects", subtitle: "The worm reached 49 of my 124 personal repositories",
    period: "2026, with history forged back to 2021", scans: ["personal-projects"],
    stats: [
      { label: "Repositories infected", value: "49 / 124" }, { label: "Malicious changes", value: "126" },
      { label: "Caught by keyword scan", value: "7" }, { label: "Commits with forged dates", value: "104" },
    ],
    summary: "After the Platform A incident, I scanned every personal project on my GitHub account, from shops and landing pages to Flutter apps and APIs, leaving out company projects. Forty-nine were infected. In most of them the attacker rewrote old history: the malicious VS Code settings sit inside commits dated as far back as 2021, with my name and the original message, but GitHub shows the repositories were actually pushed in bursts in 2026 (21 July, 30 September and 20 to 21 October). The keyword scanner caught 7 of the 126 malicious changes. Most of these repositories were never used to train the model, so this is also a fresh test of it.",
    timeline: [
      { date: "Apr 2026", text: "Earliest real-dated infection: editor settings in my profile repository." },
      { date: "26 Jun 2026", text: "Loader appended to tailwind, postcss and vite configs across eight shop and app projects." },
      { date: "21 Jul 2026", text: "About 80 repositories were last pushed on this one day; old commits rewritten to carry a folder-open task that runs a fake font file." },
      { date: "Sep to Oct 2026", text: "More bursts on 30 Sep and 20 to 21 Oct; .gitignore hide-lists added to newer projects." },
      { date: "10 Dec 2026", text: "Scanned with Toolchain Guard: 124 repositories checked in one run; 49 infected." },
    ],
    techniques: ["History rewriting with forged dates", "Editor auto-run task", "Fake font payload", "Build-config loader", ".gitignore hide-list"],
  },
  {
    id: "career-pack", title: "Career repository", subtitle: "Personal repository, forged commit force-pushed to GitHub",
    period: "November to December 2026", scans: ["career-pack"],
    stats: [
      { label: "Hidden payload", value: "33 KB" }, { label: "Alerts", value: "3" },
      { label: "Keyword scan hits", value: "0" }, { label: "Detection score", value: "0.99" },
    ],
    summary: "A clean commit made on my own laptop on 24 November was later replaced on GitHub by a forged copy with the same author, timestamp and message, plus a hidden 33 KB Node.js file and an editor task that runs it whenever the folder is opened. A later commit was dropped from the remote. The keyword scanner found nothing; Toolchain Guard scored the change 0.99.",
    timeline: [
      { date: "24 Nov 2026", text: "Clean commit made locally." },
      { date: "By 7 Dec 2026", text: "Remote main force-updated with a rewritten copy carrying .vscode/ink and a folder-open task." },
      { date: "9 Dec 2026", text: "Flagged by Toolchain Guard while evaluating the model; confirmed by comparing local and remote history." },
    ],
    techniques: ["History rewriting and force-push", "Editor auto-run task", "Hidden output"],
  },
  {
    id: "portfolio", title: "Portfolio website", subtitle: "Personal project, re-infected after a clean-up",
    period: "June to September 2026", scans: ["igudy-portfolio"],
    stats: [{ label: "Alerts", value: "8" }, { label: "Missed by keyword scan", value: "5" }, { label: "Waves", value: "2" }, { label: "Branches carrying it", value: "4" }],
    summary: "The June wave added a hide-list, a fake fa-solid-400.woff2 and folder-open tasks. In September the loader came back inside postcss.config.js, including in a commit whose own message says it removes the malware.",
    timeline: [
      { date: "5 Jun 2026", text: "Hide-list, fake font and VS Code auto-run tasks added." },
      { date: "2 Sep 2026", text: "Loader appended to postcss.config.js." },
      { date: "10 Sep 2026", text: "A clean-up commit still carries the loader: the infection rode along with the fix." },
    ],
    techniques: ["Fake font payload", "Editor auto-run task", "Build-config loader", "Re-infection after clean-up"],
  },
  {
    id: "ig-cb", title: "Micro-frontend platform", subtitle: "Two micro-frontends infected in one commit",
    period: "September 2026", scans: ["ig-cb-frontend"],
    stats: [{ label: "Alerts", value: "3" }, { label: "Micro-frontends hit", value: "2" }, { label: "Missed by keyword scan", value: "1" }, { label: "Commits", value: "1" }],
    summary: "A single commit about module resolution also appended the loader to the postcss.config.js of two separate micro-frontends and added a hide-list entry.",
    timeline: [{ date: "26 Sep 2026", text: "Loader added to ig-auth-mfe and ig-dashboard-mfe, plus .gitignore entry." }],
    techniques: ["Build-config loader", ".gitignore hide-list"],
  },
];

export type Threat = { name: string; when: string; scale: string; text: string; source: string; url: string };
export const LANDSCAPE: Threat[] = [
  { name: "PolinRider", when: "2026", scale: "7,609 repositories, 2,330 accounts",
    text: "The campaign behind the incidents on this site: loaders hidden after whitespace in build configs, fake font files, folder-open VS Code tasks, .gitignore hide-lists and force-pushed forged commits.",
    source: "Cloud Security Alliance (2026); StepSecurity (2026)", url: "https://www.stepsecurity.io/blog/polinrider-malware-open-source-pull-requests" },
  { name: "Shai-Hulud 2.0", when: "Nov 2025", scale: "25,000+ malicious GitHub repositories",
    text: "Self-replicating npm worm. When it could not find credentials to steal, it overwrote and deleted every file in the developer's home folder.",
    source: "Unit 42 (2025); Kaspersky (2025)", url: "https://securelist.com/shai-hulud-2-0/118214/" },
  { name: "Shai-Hulud", when: "Sep 2025", scale: "500+ npm packages",
    text: "Stole npm tokens from developer machines and republished infected versions of the victims' own packages. CISA issued an alert.",
    source: "CISA (2025)", url: "https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem" },
  { name: "GlassWorm", when: "Oct 2025", scale: "35,800 installs",
    text: "Self-spreading worm in VS Code / OpenVSX extensions, hidden with invisible Unicode characters; stole developer credentials to infect more packages.",
    source: "Koi Security via Palo Alto Networks (2025)", url: "https://www.paloaltonetworks.com/blog/security-operations/glassworm-first-self-propagating-worm-using-invisible-code-hits-openvsx-marketplace/" },
  { name: "Contagious Interview", when: "2022 to 2026", scale: "1,700+ malicious packages since Jan 2025",
    text: "Fake recruiters ask developers to run a coding test; the project carries malware that auto-runs in VS Code.",
    source: "Microsoft (2026); Cloud Security Alliance (2026)", url: "https://www.microsoft.com/en-us/security/blog/2026/03/11/contagious-interview-malware-delivered-through-fake-developer-job-interviews/" },
];

// Sonatype, State of the Software Supply Chain. Periods differ slightly between editions (see notes).
export const MALWARE_GROWTH = {
  yearly: [
    { label: "2019 to 2022", value: 122500, note: "all four years combined, implied by the 2023 report (\"2x all previous years combined\")" },
    { label: "2023", value: 245000, note: "2023 report" },
    { label: "2024", value: 512847, note: "12 months to Aug 2024, +156% on the year before" },
    { label: "2025", value: 454600, note: "calendar 2025; 89% of it logged in Q4 alone" },
  ],
  cumulative: "1.23 million+",
  npmShare: "99%+",
  sources: [
    { label: "Sonatype (2023)", url: "https://www.sonatype.com/state-of-the-software-supply-chain/2023/introduction" },
    { label: "Sonatype (2024)", url: "https://www.sonatype.com/state-of-the-software-supply-chain/2024/introduction" },
    { label: "Sonatype (2026)", url: "https://www.sonatype.com/state-of-the-software-supply-chain/2026/open-source-malware" },
  ],
};
