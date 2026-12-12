# IKAR public threat-intelligence catalogue

This change ports only the Android public-intelligence integration onto the current ARMv7 Flutter line. It does not merge the older Compose-era feature branch.

## Sources and meaning
- Aprensec Intelligence: MD5, SHA-1 and SHA-256 file-hash indicators.
- TweetFeed: community-reported MD5/SHA-256 indicators; treat as unverified context only.
- CISA KEV: known-exploited vulnerability (CVE) records, stored separately from file hashes. A CVE is not a malware signature.

## Android behavior
- WorkManager performs an initial network-connected sync and schedules recurring sync approximately every 24 hours.
- Downloads are streamed to app cache; snapshot SHA-256 and record counts are checked against the mirror manifest before import.
- Hashes are deduplicated by algorithm and value in SQLite. CVEs are stored in a separate table.
- The existing local catalogue is replaced only after all snapshots validate successfully; failed updates preserve the prior local database.
- File scans compute SHA-256, SHA-1 and MD5 and consult the local catalogue. A match is reported as an indicator for review; it is not proof of infection and does not automatically block or quarantine a file.
- The scanner/dashboard must display actual local counts and last successful update, not the publisher's advertised source totals.

## Operational caveats
- YARA Forge remains independent and is not modified by this integration.
- Android may defer periodic work due to battery/network policies.
- The mirror URL currently reads feature/github-actions-intel-mirror in the separate IKAR-Cloudflare-Worker- repository. Its scheduled collector is not considered production-active until its own PR is merged.
- The manifest digest validates snapshot consistency, not a separate publisher signature.
- Review source redistribution terms before commercial redistribution.
- A successful CI build and a physical ARMv7 device test are required before release.
