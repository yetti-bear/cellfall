<!-- Managed by LaunchHub Track D (`launchhub security sync`). Update launchhub.yaml or vault/GOVERNANCE_DECISIONS.yaml instead of hand-forking. -->
# Security Policy — CellFall™

**Publisher:** YettiBear Studio (WA LLC Pending Formation)  
**Repository:** `yetti-bear/cellfall`  
**License:** `AGPL-3.0-only`  
**Privacy Policy:** https://yetti-bear.github.io/legal/privacy/cellfall/

## 1. Reporting a Vulnerability

Please **do not** open a public GitHub issue for security or privacy vulnerabilities.
Report issues privately via **[GitHub Private Vulnerability Reporting](https://github.com/yetti-bear/cellfall/security/advisories/new)** (GitHub Private Vulnerability Reporting (upgrade to security@<llc-domain> once domain is active)). We aim to acknowledge reports within 48 hours.

## 2. Architectural Privacy & Security Baseline

- **Zero-Server / Subpoena-Empty Architecture (Tier 0):** No developer telemetry, no central user database, and no user accounts.
- **Cryptography & Export Compliance:** Uses custom/non-exempt cryptography (`ITSAppUsesNonExemptEncryption: true`); maintain BIS/Apple export compliance documentation alongside release tags.
- **Life-Safety Boundary:** Best-effort off-grid supplemental communication aid; never a replacement for 911/PSAP emergency services.
- **Secret Hygiene:** Release signing keys, OAuth client secrets, and store API credentials are stored exclusively in GitHub Secrets / encrypted password managers and never committed to git or plaintext cloud drives.
- **Pre-Public IP Disclosure Guard:** Private repositories enforce LaunchHub's pre-public-release patent and trademark disclosure guard in CI.

## Trademark Notice

CellFall™ is a common-law trademark of YettiBear Studio (WA LLC Pending Formation). All rights reserved.
