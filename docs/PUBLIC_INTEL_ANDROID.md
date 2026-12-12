# Public threat-intelligence catalogue on Android

## Data flow

The Android app reads the public manifest from the IKAR GitHub Actions mirror and downloads three snapshots:

- Aprensec Intelligence: MD5, SHA-1 and SHA-256 file hashes.
- TweetFeed: MD5 and SHA-256 community reports.
- CISA KEV: CVE vulnerability records.

YARA Forge is independent. This sync imports no YARA rules and does not change the YARA Forge update worker.

## Validation and storage

- The manifest must identify the expected snapshot filename, a SHA-256 digest and a positive record count.
- Each snapshot is downloaded to the app cache with a fixed-size buffer. No whole-file byte array is used for the download.
- The SHA-256 is checked against the serialized JSON bytes published by the collector (the collector adds one final LF after hashing).
- The JSON record count must match the manifest. Hash algorithm/length and CVE identifier formats are validated before import.
- Hashes are deduplicated by algorithm + value while preserving source names. CVEs are stored in a separate SQLite table.
- All three snapshots are validated before the local catalogue is replaced in one database transaction. A failed or incomplete update leaves the previous catalogue intact.
- The worker keeps a 48 MiB free-space reserve on the device. This is a storage safety check, not a fixed feed-size or record-count ceiling.

## Detection policy

A file scan computes SHA-256 as before and also computes SHA-1 and MD5 to query the offline catalogue. A match is reported as an indicator requiring review. It is not a proof of infection and does not trigger automatic blocking or quarantine.

TweetFeed is community-reported and unverified; it must never be used alone to block. Aprensec's publisher-described corroboration is recorded as provenance, not as an independent IKAR verdict. CISA CVEs describe known exploited vulnerabilities and are not malware file signatures.

## Update scheduling

WorkManager schedules a network-connected initial sync and a recurring update approximately every 24 hours. Android may defer background work due to battery and network restrictions. The previous local catalogue remains available offline between updates.

## Release state and caveats

The configured mirror URL currently targets the `feature/github-actions-intel-mirror` branch. Switch it to the stable default branch only after the mirror PR has been reviewed and merged. The mirror manifest and snapshot digests are fetched over HTTPS; because the manifest is not independently signed, this provides consistency checking, not a separate publisher signature.

Aprensec and TweetFeed redistribution terms are still subject to review before commercial redistribution. The GitHub mirror currently reports 2,748 Aprensec hash records, 302 TweetFeed reports and 1,826 CISA CVEs; cross-source hash deduplication means the Android unique hash count may be lower than 3,050. These are mirror source counts, not proof that the phone has imported them. The Android app reports its actual local counts after a successful sync.

A CI build and a physical ARMv7 device test are required before considering this integration validated for release.
