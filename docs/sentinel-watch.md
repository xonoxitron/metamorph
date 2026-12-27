# Sentinel watch

Sentinel watch is the automated half of the anti-trap loop. It polls a repository's recent
commits, filters for security-relevant changes, captures the diff excerpt, and updates a
baseline so the next run only reports new drift.

It is generic. Point it at any perimeter, proxy, WAF, honeypot, or agent gateway repository.

---

## 1. Config

`sentinel-watch.json`:

```json
{
  "schema": "metamorph/sentinel-watch@1",
  "repos": [
    {
      "repo": "owner/perimeter",
      "baseline": null,
      "keywords": ["trap", "canary", "fingerprint", "maze", "waf", "vlm", "ssh",
                   "discovery", "honeypot", "policy", "probe", "deception",
                   "sentinel", "behavioral", "sidecar", "verdict"]
    }
  ]
}
```

`baseline` is the last reviewed commit SHA. `null` means initialize on the next run.
`keywords` is optional; when omitted, the CLI uses the same canonical 16-keyword
`SENTINEL_KEYWORDS` list shown above.

Per-repo entries also accept an `enabled` flag. A paused entry (`"enabled": false`) is
skipped by both the scan loop and `--init`, and its baseline is preserved verbatim. When
resuming a paused repo, set `"enabled": true` and either run `--check` / `--apply` to inspect
drift since the preserved baseline, or run `--init --force` to reset the baseline to the
current HEAD (`--init` without `--force` leaves any non-null baseline untouched):

```json
{
  "schema": "metamorph/sentinel-watch@1",
  "repos": [
    {
      "repo": "owner/live-gate",
      "baseline": "1b50fc1955294af9ebfd74383e07ad0d409c275f"
    },
    {
      "repo": "owner/vanished-perimeter",
      "baseline": "637a8abcffa7a1d8867052b223d73f2586271ee8198207b4d37002b6f9672c5f",
      "enabled": false
    }
  ]
}
```

This is how the production watch is wired: a live public gate codebase provides the
active drift signal, while a perimeter that went private (or was deleted) stays paused
with its last-known baseline instead of erroring every tick. A mirror clone of a
vanished upstream can be kept outside the repository for offline analysis.

---

## 2. Commands

```bash
# Initialize baselines without reporting history (--init --force resets existing baselines)
metamorph sentinel-watch sentinel-watch.json --init

# Check for new security-relevant commits; exit 1 on hits; --out writes the JSON report
metamorph sentinel-watch sentinel-watch.json --check --out sentinel-watch-report.json

# Apply the newest baseline after review
metamorph sentinel-watch sentinel-watch.json --apply

# Poll every hour, five times
metamorph sentinel-watch sentinel-watch.json --loop 5 --interval 3600

# Add a repo on first use
metamorph sentinel-watch sentinel-watch.json --repo owner/perimeter --init
```

`--check` is the CI mode: it returns 1 when new code hits exist. Docs-only hits are reported
but do not fail unless `--include-docs` is set. `--apply` advances the baseline only after the
report has been reviewed. `--json` emits the full report.

---

## 3. What it reports

1. Commit SHA, date, subject, and URL.
2. Matched keywords.
3. Scope: `code` when a source file changed, `docs` otherwise.
4. Changed files, capped at 40.
5. Up to 20 diff lines containing a keyword.
6. Baseline state: initialized, checked, or baseline missing from the page.

The report schema is `metamorph/sentinel-watch-report@1`.

---

## 4. Automation

Cron:

```cron
17 6 * * 1 cd /path/to/repo && python3 skills/metamorph/scripts/metamorph.py \
  sentinel-watch sentinel-watch.json --check --out sentinel-watch-report.json
```

GitHub Action:

```yaml
name: sentinel-watch
on:
  schedule:
    - cron: "17 6 * * 1"
  workflow_dispatch:
jobs:
  watch:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.12"
      - run: python3 skills/metamorph/scripts/metamorph.py sentinel-watch \
               sentinel-watch.json --check --out sentinel-watch-report.json
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        if: always()
        with:
          name: sentinel-watch-report
          path: sentinel-watch-report.json
```

A failed check is the alert. Keep the baseline in version control and advance it in a
separate reviewed commit, or run `--apply` from a scheduled branch.

---

## 5. Loop discipline

1. Watch one page of commits. If the baseline is older than the page, the report says
   `baseline_missing`; increase `--limit` or initialize a fresh baseline.
2. Read the diff excerpt, not just the subject.
3. Update `trap_scan` only for signatures that can be detected generically.
4. Add a test fixture for every new finding.
5. Rerun `trap`, `validate --strict`, `distill --check`, and `eval`.
6. One update per drift cycle. One in, one out.

The watch loop detects change. It does not rewrite the harness by itself.
