# ShadowStatic v3.1

Static analyzer for blue teams. **Files are read as bytes only — never executed.**
Python stdlib only, **100% offline, no external APIs, no telemetry**.
Runs anywhere Python 3 runs: Linux, Kali, NetHunter, proot, Termux.

Scans Android APKs plus Python / PHP / Bash / PowerShell / JavaScript / C-C++
scripts, and gives a 0–100 risk score with a plain-language list of *why*
it scored that way.

> **Disclaimer:** This is a heuristic static analyzer, not ground truth.
> Results can include false positives and false negatives. Always verify
> manually before acting on a verdict, especially before deleting or
> reporting a file.

---

## Table of contents

- [How it works](#how-it-works)
- [Features](#features)
- [Requirements](#requirements)
- [Install](#install)
- [Usage](#usage)
- [What gets read from an APK](#what-gets-read-from-an-apk)
- [Module-by-module reference](#module-by-module-reference)
- [Scoring & risk levels](#scoring--risk-levels)
- [Project layout](#project-layout)
- [Notes & known limitations](#notes--known-limitations)
- [Contributing](#contributing)
- [License](#license)

---

## How it works

Every scan runs through one pipeline (`core/pipeline.py`), whatever the file
type:

1. **Read the file as raw bytes.** Nothing is ever executed, unpacked and
   run, or sent anywhere.
2. **Identify the file.** Checks whether it's a ZIP that contains
   `AndroidManifest.xml` (= APK) or treats it as a text script otherwise.
3. **Run the matching analysis path:**
   - **APK path** → manifest parsing, certificate extraction, permission/behavior
     analysis, content inspection, IOC extraction (all in one aggregator,
     `analysis/apk_scanner.py`).
   - **Script path** → obfuscation detection, automatic deobfuscation,
     behavior heuristics, IOC extraction.
4. **Match against the local database** (`database/signatures.json`) —
   exact hash matches and rule-based signatures (reverse shells, webshells,
   ransomware patterns, etc.).
5. **Score everything**, with per-category caps so a tool that touches many
   categories at once (common in legitimate multi-purpose software) doesn't
   automatically outscore a file that's narrowly but intensely malicious in
   one category.
6. **Produce a verdict** (`CLEAN/LOW`, `SUSPICIOUS`, `MALICIOUS`,
   `CRITICAL RISK`, or `RISKWARE/PUA`) plus a ranked list of *reasons* —
   every point added is traceable to a specific finding, so the verdict is
   never a black box.
7. **Present the result** as a VirusTotal-style engine table, a full console
   report, and optionally JSON/HTML export — all from the same result dict,
   so every output format shows identical data.

The same pipeline backs the CLI, `--batch` mode, and JSON/HTML export, so
there is exactly one place where detection logic lives (`core/pipeline.py`);
everything else is presentation.

---

## Features

- **APK analysis** — permissions (including ones declared on components,
  not just `<uses-permission>`), signing certificate (v1/v2/v3), manifest
  components, embedded/disguised payloads, ZIP anomalies, IOCs.
- **Mod/repack detection** — pin a trusted certificate from an official
  APK; any later APK with the same package but a different cert is
  flagged `signature-mismatch`. Fully offline, nothing is uploaded.
- **Script analysis** — heuristic behavior detection (reverse shells,
  droppers, webshells, ransomware/wiper patterns, credential theft,
  persistence, defense evasion), automatic deobfuscation (base64 / hex /
  gzip / rot13), and a local hash + rule database.
- **VirusTotal-style engine view** — local detection "engines" shown as
  detected/undetected, so results read like a familiar vendor table,
  without any third-party AV involved: 10 engines for APKs, 6 for scripts.
- **History & caching** — SQLite-backed scan history with `--use-cache`
  to skip rescanning an unchanged file against unchanged rules.
- **JSON / HTML export** — machine-readable report or a styled standalone
  HTML report for sharing.

## Requirements

- Python 3.9+
- No third-party packages — standard library only.

## Install

```bash
git clone https://github.com/<you>/shadowstatic.git
cd shadowstatic
python3 analyzer.py --help
```

## Usage

```bash
# Single file (APKs are auto-detected)
python3 analyzer.py file.apk
python3 analyzer.py suspicious.ps1 --export both      # JSON + HTML report

# Batch scan a folder
python3 analyzer.py --batch ./samples --only-apk

# Skip rescanning unchanged file + rules
python3 analyzer.py file.apk --use-cache

# Scan history
python3 analyzer.py --history 20
python3 analyzer.py file.apk --no-history   # scan without recording it to history

# Mod / repack detection (fully offline)
python3 analyzer.py --trust-cert official.apk   # pin cert from an OFFICIAL APK
python3 analyzer.py --trusted                   # list pinned packages
python3 analyzer.py mod.apk                     # same package, different cert -> flagged

# Grow the local hash database from your own malware corpus
python3 import_corpus.py ./malware_folder

# Run the test suite
python3 -m unittest tests.test_smoke -v

# Optional: build an obfuscated distribution before publishing (see Notes)
python3 tools/build_obfuscated.py
```

## What gets read from an APK

| Section | Contents |
|---|---|
| Identity | hashes, package name, version, SDK, app label |
| Signing cert | v1 (META-INF) + v2/v3 (APK Signing Block): subject, issuer, validity, algorithm, SHA-256 |
| Permissions | grouped by risk; includes permissions declared **on components** (Accessibility, DeviceAdmin, NotificationListener) |
| Components | boot-start receivers, SMS receivers, missing launcher icon, generic app label, exported components |
| APK contents | embedded APK/DEX, disguised payloads (e.g. a `.png` that is really an ELF), high-entropy assets, ZIP anomalies |
| IOCs | Telegram bot tokens, Discord webhooks, DDNS/tunnel domains, URLs pointing at raw IPs — public DNS resolvers are shown as info, not treated as a threat |
| Verdict | score + ranked reasons ("why this score"), 0–100 scale, local VT-style engines (10 for APKs, 6 for scripts) |

---

## Module-by-module reference

### `core/` — orchestration, scoring plumbing

| File | Purpose |
|---|---|
| `pipeline.py` | The single scan entry point. Takes a file path, runs the right analysis path (APK or script), and returns one result dict. CLI, batch mode, and export all call this — detection logic lives here exactly once. |
| `engines.py` | Builds the VirusTotal-style "engine" list (`build_engines`) from the scan result, and `summarize()` computes the `N/total` detection ratio shown in reports. |
| `file_info.py` | Computes hashes, file type guess (by extension/magic bytes), entropy, and decodes text for non-APK files. |
| `hasher.py` | MD5/SHA-1/SHA-256 of raw bytes. |
| `entropy.py` | Shannon entropy of a byte string — used to flag encrypted/packed blobs (random data has high entropy; plain text/code does not). |
| `history.py` | SQLite-backed scan history. `record()` saves a report; `find_cached()` backs `--use-cache` by keying on file hash **and** a fingerprint of the current rules/database, so a stale cache is never reused after you update detection rules. |
| `trusted.py` | The local trusted-certificate store used for mod/repack detection. `add()` pins a package's cert fingerprint(s); `check()` returns `match` / `mismatch` / `unsigned` / `unknown` for a later scan. |
| `config.py` | Resolves where user data (history DB, trusted certs) lives — `~/.shadowstatic` by default, overridable via `SHADOWSTATIC_HOME`. |

### `analysis/` — the actual detection logic

| File | Purpose |
|---|---|
| `apk_parser.py` | Parses Android's **binary XML** format directly (no external library) to read `AndroidManifest.xml`: package name, SDK versions, permissions, and every component (activity/service/receiver/provider) with its exported flag, bound permission, and intent-filter actions. |
| `apk_cert.py` | Extracts the APK's signing certificate(s) from both the legacy v1 scheme (`META-INF/*.RSA`, PKCS#7) and the modern v2/v3 APK Signing Block, including a minimal from-scratch DER/X.509 parser — no `openssl` dependency. This is what makes mod/repack detection possible. |
| `apk_contents.py` | Walks every entry in the APK ZIP looking for things that shouldn't be there: a file extension that doesn't match its actual content (e.g. `.png` that is really an ELF binary), an embedded APK or DEX file, path-traversal entry names, duplicate ZIP entries, or unexplained high-entropy assets. |
| `apk_scanner.py` | The APK aggregator. Calls the three modules above plus `ioc.py`, combines permissions + behaviors + manifest components + certificate + contents + IOCs into one score, and produces the ranked list of score "reasons". |
| `behavior.py` | Regex-based heuristics for script behavior (shell execution, reverse shells, credential access, persistence, defense evasion, etc.), with diminishing returns per rule and a score cap per category so a file touching many categories doesn't runaway-score. |
| `obfuscation.py` | Flags obfuscation techniques in scripts (base64/hex decoding calls, XOR, gzip/deflate payloads, char-code construction). |
| `deobfuscator.py` | Finds base64/hex blobs embedded in a script, decodes them, and recursively unwraps common PHP `gzinflate(base64_decode(...))` chains — so a scan also sees behavior hidden inside an encoded payload, not just the outer wrapper. |
| `db_scanner.py` | Matches a file's hash and text against `database/signatures.json`: exact hash matches, simple string/regex rules, and composite rules (e.g. "file enumeration AND mass delete" = wiper-like) that auto-escalate to `CRITICAL`. |
| `ioc.py` | Extracts URLs, IPv4 addresses, and emails via regex, then filters out noise: private/non-routable IPs, public DNS resolvers (labeled info, not a threat), and template placeholders like `{domain}` that are code, not real endpoints. |

### `rules/` and `database/` — what the engine looks for

- **`rules/signatures.py`** — Python dictionaries defining every regex rule
  and its score weight: obfuscation patterns, script behaviors, dangerous
  APK permissions, permission *combinations* typical of specific malware
  families (e.g. Overlay + Accessibility = banking-trojan pattern), PUA
  family fingerprints, and APK-specific IOC patterns.
- **`database/signatures.json`** — the local hash database (grown via
  `import_corpus.py`) and a separate rule set (reverse shells, webshells,
  ransomware/wiper behavior, miners, credential stealers, persistence) with
  IDs, categories, and weights. This is the file `--use-cache` fingerprints,
  so editing it invalidates old cached results automatically.

### `output/` — turning a result dict into something readable

| File | Purpose |
|---|---|
| `reporter.py` | Prints the full console report section by section (file info, behaviors, IOCs, engines, verdict). |
| `exporter.py` | `build_report()` turns the internal result dict into the stable report shape used for JSON/HTML export; `export_json()` and `export_html()` write it out. |
| `colors.py` | ANSI color codes used by the console reporter. |

### `utils/` — small shared helpers

| File | Purpose |
|---|---|
| `scorer.py` | `get_risk_level()` turns a numeric score into a verdict string + risk tier, with overrides for forced-critical findings and PUA/riskware families. |
| `banner.py` | The CLI startup banner. |

### `tools/build_obfuscated.py`

Optional build step: compiles every `.py` file to bytecode and wraps it in a
small `.py` stub so the distributed source isn't plain-text readable. See
[Notes & known limitations](#notes--known-limitations) for what this does
and does not protect against.

---

## Scoring & risk levels

Every finding adds points, grouped into categories (permissions, behaviors,
certificate, components, contents, IOCs, database rule matches). Each
category has its **own cap**, applied before the categories are summed —
this is deliberate: a legitimate multi-purpose tool (e.g. a pentest
framework) naturally touches many categories a little, while a narrowly
malicious file scores heavily in one or two. Capping per category means the
first doesn't get punished for breadth, and the second still gets its full
score within its own category.

The total score maps to a verdict (`utils/scorer.py`):

| Score | Verdict |
|---|---|
| < 30 | `CLEAN / LOW` |
| 30–49 | `SUSPICIOUS` |
| 50–79 | `MALICIOUS` |
| ≥ 80 | `CRITICAL RISK` |

Two things override this scale regardless of the numeric total:

- **Forced CRITICAL** — an exact hash match against the local malware
  database, or a composite rule designed to have a very low false-positive
  rate (e.g. ransomware behavior chain, mass-deletion wiper pattern,
  signature-mismatch on a pinned trusted package).
- **RISKWARE/PUA** — a matched PUA family (patcher, cheat tool) with no
  strong malware signal present caps the verdict at `MEDIUM` risk and
  labels it `RISKWARE`, not `MALICIOUS` — the app itself isn't hostile,
  what it *does* is risky.

Every point contributing to the score is recorded as a `(points, category,
reason)` tuple and shown ranked in the report, so "why did this score 51"
always has a concrete answer instead of a single opaque number.

---

## Project layout

```
analyzer.py             CLI entry point
import_corpus.py        add file hashes to the local database
core/
  pipeline.py            pure scan logic (no printing) -> result dict
  engines.py             VirusTotal-style multi-engine view (all LOCAL)
  trusted.py             trusted-cert store (~/.shadowstatic/trusted_certs.json)
  history.py             SQLite scan history + cache
analysis/
  apk_parser.py          AndroidManifest binary XML parser
  apk_cert.py             signing-certificate parser (DER/PKCS#7), no openssl
  apk_contents.py         APK content inspection (hidden/disguised payloads)
  apk_scanner.py          aggregates permissions, behavior, cert, contents, IOCs
  behavior.py / obfuscation.py / deobfuscator.py / db_scanner.py / ioc.py
rules/signatures.py      detection rule definitions
database/signatures.json local hash + rule database
output/                  console reporter + JSON/HTML exporter
utils/                   risk-level scoring, CLI banner
tests/                   unit tests (synthetic APKs, no real samples needed)
tools/build_obfuscated.py  optional build step; see note below
```

## Notes & known limitations

- `PUA / RISKWARE` means a risky app (patcher, cheat tool), **not malware**.
  The risk is in what the app does, not that it's inherently hostile.
- There is no community reputation data (no "N/70 vendors flagged this").
  Substitutes: your own local hash DB, scan history cache, and trusted-cert list.
- A real app's label is usually a resource reference rather than a literal
  string, so the generic-label check only fires when the label is a plain
  string in the manifest.
- This is static analysis only — nothing is ever executed, so pure
  runtime/packed behavior that only appears at execution time won't be seen.
- `tools/build_obfuscated.py` can produce an obfuscated build for
  distribution. It raises the bar against casual source reading but is
  **not** strong protection against a determined reverse engineer.

## Contributing

Issues and PRs are welcome — new behavior rules, IOC patterns, APK family
signatures, and false-positive reports are all useful. Please include a
synthetic or redacted sample (see `tests/axml_builder.py` for building
fake APKs) rather than real malware when filing issues.

## License

Add your license of choice here (MIT/Apache-2.0/GPL-3.0, etc.) before
publishing.
