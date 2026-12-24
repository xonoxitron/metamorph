# PoC forensics: treating public exploits as hostile code

A public PoC is a supply-chain attack with a README. It exists to make you run something.
The operator's rule: **download, hash, read, rebuild, never execute the original.**

---

## 1. Quarantine layout

```
quarantine/
├── 2026-12-20T101500Z__acme-poc-github__a1b2c3d4/
│   ├── artifact          # exact bytes as downloaded (literal filename "artifact")
│   ├── provenance.json   # per-fetch metadata (schema: metamorph/poc-artifact@1)
│   ├── lint.txt          # static triage findings
│   └── notes.md          # operator notes: what it claims vs. actually does
```

Every entry is immutable. Corrections go in `notes.md`, never by overwriting the artifact.

`metamorph fetch <url> --out quarantine/` produces the above:
- follows redirects, records the final URL (redirect chains are a classic bait-and-switch);
- names the directory `<stamp>__<slug>__<sha256[:8]>/` and writes raw bytes to `artifact`;
- stores SHA-256, byte size, `content_type`, and `http_status` in `provenance.json`
  (`schema: "metamorph/poc-artifact@1"`), distinct from the dossier-root index
  `poc-provenance.json` (`schema: "metamorph/poc-provenance@1"`);
- runs the static lint and writes `lint.txt` (pass `--max-bytes` to cap download size).

---

## 2. Static triage: what to look for

Run these before opening the file in an editor:

```bash
file artifact
sha256sum artifact
strings -n 6 artifact | head -200
binwalk artifact            # embedded archives/binaries (if installed)
```

### Pattern table

| Pattern | Why it matters |
|---|---|
| `curl ... \| bash`, `wget ... \| sh` | remote code execution by design |
| `eval(`, `exec(`, `subprocess`, `os.system`, `Runtime.exec` | untrusted execution |
| long base64/hex blob decoded at runtime | staged payload |
| `npm install`, `postinstall`, `preinstall` in package.json | install-time execution |
| `setup.py` with `cmdclass`/`install_requires` hooks | pip install-time execution |
| `docker run`, `docker-compose up` with `--privileged` | host escape surface |
| `xmrig`, `stratum+tcp`, `minerd`, wallet addresses | cryptominer |
| Discord webhook, Telegram bot API, `pastebin.com/raw`, `transfer.sh` | exfil/beacon |
| `requests.post(` to an IP literal or DDNS domain | telemetry/backdoor |
| `~/.ssh`, `.aws/credentials`, `wallet.dat`, browser profile paths | stealer behavior |
| `chmod 777`, `setuid`, `LD_PRELOAD` writes | persistence/privilege |
| `tar --absolute-names`, `../` in archive entries | path traversal on extract |
| ELF/PE inside a "python" PoC | the real payload is the binary |

`metamorph lint <path>` flags the common set; treat its output as a starting point, not a
verdict. Read the code.

### Archive rules

```bash
# never as root, never trusting paths
mkdir -p extract && tar -xf artifact -C extract --no-same-owner --no-same-permissions
find extract -type l -ls        # symlink escapes
find extract -name '..*' -o -path '*../*'
find extract -perm -4000 -ls    # setuid
```

Zip: `unzip -l` first, then extract with `-o` into a dedicated dir; check for `../`.
Never extract into a directory that contains your tools.

---

## 3. Provenance record

Per-fetch `quarantine/<dir>/provenance.json` (`metamorph/poc-artifact@1`):

```json
{
  "schema": "metamorph/poc-artifact@1",
  "name": "acme-poc",
  "path": "quarantine/2026-12-20T101500Z__acme-poc__a1b2c3d4/artifact",
  "sha256": "a1b2c3d4...",
  "size": 18422,
  "source_url": "https://github.com/x/y/raw/main/poc.py",
  "final_url": "https://raw.githubusercontent.com/x/y/main/poc.py",
  "fetched_at": "2026-12-20T10:15:00Z",
  "content_type": "text/plain",
  "http_status": 200,
  "license": "unknown",
  "lint": {
    "verdict": "suspicious",
    "findings": [
      {"rule": "base64_blob", "severity": "medium", "line": 42, "sample": "TVqQAAM..."}
    ]
  }
}
```

Summarize all harvested entries into the dossier-root index `poc-provenance.json`
(`schema: "metamorph/poc-provenance@1"`, `{"schema": ..., "artifacts": [...]}`), adding
`claims`, `actually_does`, `trigger_constraints`, `iocs`, and `rebuild` notes per entry.

---

## 4. Rebuild protocol (the only way to run a PoC)

1. **Read it fully.** Every line. If you cannot explain a line, it does not run.
2. **Strip the wrapper.** Keep only the trigger logic: the bytes, the request, the harness.
   Delete installers, telemetry, and "convenience" scripts.
3. **Reimplement in your own harness** where practical, a 20-line Python socket script you
   wrote beats a 400-line repo you did not.
4. **Run in the lab**, network-isolated, snapshot before, snapshot after.
5. **Diff the artifact against the rebuild** in `poc-digest.md`: what did the original do
   that yours does not? That delta is often the interesting part.

---

## 5. What a PoC usually does NOT give you

| PoC claim | Reality |
|---|---|
| "RCE" | a crash with controlled bytes nearby |
| "reliable" | works on the author's machine, one build |
| "bypasses ASLR" | leaks an address in a debug print |
| "heap overflow" | OOB read, no write |
| "authentication bypass" | skips a UI check, not the server check |
| "works on latest" | works on the version in the README from two years ago |

Your value is the gap. Write it down explicitly in `poc-digest.md` under **"what it leaves
on the table"**, that sentence drives Stage M2.

---

## 6. Trigger-constraint extraction

For each PoC, capture:

- exact version/build tested by the author (and whether the code enforces it);
- architecture and word size (offsets are build-specific);
- required config, feature flags, preceding requests/state;
- protocol framing (raw bytes, HTTP path, multipart, chunked);
- dependencies pinned in the PoC (a "PoC" that needs a 4-year-old library is a fingerprint
  of the author's box, not a capability).

Offsets and ROP gadgets from a PoC are **leads**, never truth. Re-derive them for your build.

---

## 7. IOC extraction for the dossier

Every fetched artifact yields a small IOC set: URLs, domains, IPs, hashes, filenames,
mutex/registry keys, user-agents. Record them in `poc-provenance.json` and, if the PoC is
malicious, in the engagement notes. Operators get burned by a "PoC" that phones home from
the lab and reveals the engagement.

---

## 8. Licensing and attribution

- Record the artifact's license (or "unknown"). Public PoCs are often unlicensed, which
  means all rights reserved by default, reimplement rather than copy where it matters.
- Never present a fetched PoC as your own work. The dossier separates **prior art** from
  **operator contribution** explicitly.

---

## 9. Failure modes to watch

- Running `pip install -r requirements.txt` from a PoC repo → arbitrary code at install.
- Running a PoC repo's `docker-compose up` with default settings → privileged containers.
- Copying offsets without rebuilding → "works on my machine" that never reproduces.
- Trusting the PoC's own success banner → the banner is printed unconditionally more often
  than you would like to believe.
