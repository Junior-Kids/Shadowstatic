# ShadowStatic v3.1

Static analyzer for blue teams (never executes files). Python stdlib only, **100% offline, no APIs**. Runs on Kali/NetHunter/proot/Termux.

## Usage
```
python3 analyzer.py file.apk                  # scan one file (APKs auto-detected)
python3 analyzer.py file.apk --export both    # JSON + HTML report
python3 analyzer.py --batch ./folder --only-apk
python3 analyzer.py file --use-cache          # skip scan if file + rules are unchanged
python3 analyzer.py --history 20              # scan history

# Mod/repack detection (offline):
python3 analyzer.py --trust-cert official.apk # store cert from an OFFICIAL APK (Play Store / developer site)
python3 analyzer.py --trusted                 # list trusted packages
python3 analyzer.py mod.apk                   # same package + different cert => signature-mismatch

python3 import_corpus.py ./malware_folder     # add hashes to the local database
python3 -m unittest tests.test_smoke -v       # run tests
```

## What is read from an APK
| Section | Contents |
|---|---|
| Identity | hashes, package, version, SDK, app label |
| Signing cert | v1 (META-INF) + v2/v3 (APK Signing Block): subject, issuer, validity, algorithm, SHA-256 |
| Permissions | grouped by risk; **permissions declared on components** (Accessibility, DeviceAdmin, NotificationListener) are included |
| Components | boot-start receivers, SMS receivers, no launcher icon, generic app label, exported |
| APK contents | embedded APK/DEX, disguised payloads (.png that is an ELF), high-entropy assets, ZIP anomalies |
| IOCs | Telegram bot tokens, Discord webhooks, DDNS/tunnels, URLs with raw IPs (public DNS is info, not a threat) |
| Verdict | score + reasons ("why this score"), 0-100 scale, 10 local VT-style engines |

## Layout
- `core/pipeline.py`: pure scan (no printing) -> result dict
- `core/engines.py`: VirusTotal-style multi-engine view (LOCAL engines)
- `core/trusted.py`: trusted cert store (`~/.shadowstatic/trusted_certs.json`)
- `core/history.py`: SQLite history + cache
- `analysis/apk_parser.py`: AndroidManifest binary XML parser (components, intent-filters, resource IDs)
- `analysis/apk_cert.py`: certificate parser (DER/PKCS#7/Signing Block), no openssl
- `analysis/apk_contents.py`: APK content inspection
- `analysis/apk_scanner.py`: aggregator: permissions, behaviors, components, cert, contents, IOCs, score
- `rules/signatures.py` + `database/signatures.json`: detection rules

## Notes
- `PUA/RISKWARE` = risky app (patcher, cheat tool), not malware.
- No community data (AV flag counts). Substitutes: local hash DB, scan history cache, your own trusted-cert list.
- Real APKs usually reference the app label as a resource, so the generic-label check only works when the label is a string literal.
- Results may include false positives/negatives; verify manually.
