# Ransomware Leak Site Bar Chart Race

An interactive, dependency-free bar chart race tracking ransomware extortion leak-site activity over time, built on open data from [Ransomware.live](https://www.ransomware.live/).

Live views:
- **Blog post:** [https://bitsofbinary.github.io/blog/ransomware-leak-site-bar-chart-race/](https://bitsofbinary.github.io/blog/ransomware-leak-site-bar-chart-race/)
- **Standalone demo:** [https://bitsofbinary.github.io/ransomware-bar-chart-race/](https://bitsofbinary.github.io/ransomware-bar-chart-race/)

## Why a Rolling-Window Race?

All-time cumulative charts keep disrupted giants (like LockBit or Conti) near the top long after they go quiet. Switching to a **Rolling 12-Month** or **Rolling 3-Month** window highlights the waves of the ransomware ecosystem: groups surging rapidly, getting disrupted or rebranding, and new operations rising to take their place.

## Features

- **Three aggregation modes:** `12-Month Rolling` (default), `3-Month Rolling`, and `All-Time Total` (since Jan 2020)
- **Interactive controls:** Play/pause (`Space`), replay, speed (`0.5×`–`3×`), `Top 10` / `Top 15`, timeline scrubber (`←` / `→`), and click-to-pin any threat actor
- **Timeline milestones:** Contextual callouts for major disruptions and mass-exploitation waves
- **CSV export:** Download a wide CSV dataset for the active mode straight from the browser
- **Automated weekly refresh:** A scheduled GitHub Action updates `site/data/ransomware-race.json` every Monday and redeploys GitHub Pages

## Local Usage

Requires Node.js 18+ (built-in `fetch`, zero external npm dependencies):

```powershell
# Build or rebuild dataset (uses .cache/ if already downloaded)
npm run build:data

# Force fresh download from data.ransomware.live
npm run refresh:data

# Override diff sanity guardrails after a legitimate upstream cleanup
node scripts/build-dataset.mjs --refresh --force

# Run automated pipeline guardrail tests
npm test

# Preview the standalone site locally
npm run serve
```

> **Note on Ransomware.live rate limits:** Each static file on `data.ransomware.live` (`posts.json`, `victims.json`, `victims.csv`) allows one download every 30 minutes per IP. `scripts/build-dataset.mjs` automatically caches downloads in `.cache/` and falls through sources if one returns HTTP 429.

## Pipeline Guardrails & CI Safety

- **Diff & sanity validation:** Before writing `site/data/ransomware-race.json`, `scripts/build-dataset.mjs` validates schema integrity, near-zero record/group floors, and baseline diffs (rejecting >5% drops in `totalRecords` or `includedGroups`, `endMonth` regressions, or historical month zero-outs/sharp drops).
- **Anomaly diagnostics:** Historical backfills, >3× recent-month surges, and single-group mass dumps are surfaced as non-blocking warnings in logs and `$GITHUB_STEP_SUMMARY`.
- **Safe GitHub Pages deployment:** If validation fails in `.github/workflows/update-and-deploy.yml`, the existing `site/data/ransomware-race.json` is never overwritten, the `deploy` job is skipped so the last known-good Pages site stays live, and the workflow fails so GitHub sends a failure notification.
- **Manual override:** Legitimate large upstream cleanups can be approved locally with `--force` or via **Actions → Refresh Ransomware.live data and deploy Pages → Run workflow** with `force: true` (fatal schema/empty-feed errors cannot be bypassed).

## Publishing to GitHub Pages

1. Create a new repository named `ransomware-bar-chart-race` under `BitsOfBinary`.
2. Push `main` to GitHub.
3. In **Settings → Pages**, set **Source** to **GitHub Actions**.
4. Optionally trigger **Actions → Refresh Ransomware.live data and deploy Pages → Run workflow** once immediately; after that it refreshes every Monday at `06:00 UTC`.

## Attribution & Caveats

- Victim disclosure data is sourced from [Ransomware.live](https://www.ransomware.live/) (maintained by Julien Mousqueton).
- Entries are bucketed by `discovered` month (falling back to `published` or `attackdate`) starting from `2020-01`.
- Leak-site counts reflect public extortion posts rather than total real-world incidents or ransom payments.

## License

The code in this repository is licensed under the [MIT License](LICENSE). The underlying victim statistics and aggregated counts in `site/data/ransomware-race.json` are derived from [Ransomware.live](https://www.ransomware.live/) and remain subject to [Ransomware.live's Terms & Conditions](https://www.ransomware.live/terms) (including restrictions on commercial use and redistribution as an API/feed).
