# Security Policy

## Supported Versions

Vraxter LLC maintains security updates for `github.com/vraxter/hub` aligned with the `vraxter-core v1.0.x` execution-trust kernel ABI:

| Component | Supported Release | Scope |
| :--- | :--- | :--- |
| `client/` (`github.com/vraxter/hub/client`) | `1.0.x` | Index Ed25519 verification, anti-rollback, anti-downgrade, `.vxpkg` verification, HTTPS/file transport, atomic installer |
| `cmd/vxhub/` | `1.0.x` | Registry signing, offline audit verification, read-only air-gap HTTP mirror |
| `registry/` | Live | Signed RFC 8785 JCS catalog (`index.json` + `index.json.sig`) and verified `.vxpkg` packages |
| `web/` | `1.0.x` | Static Astro catalog renderer |

## Reporting a Vulnerability

**Do not open public GitHub issues for security vulnerabilities or compromised skill bundles.**

Report suspected vulnerabilities or supply-chain anomalies privately to **security@vraxter.io** with:

1. Affected component (`client/`, `cmd/vxhub/`, `registry/`, or `web/`) or skill `<name>@<version>`.
2. Vulnerability class (e.g., Ed25519 signature bypass, JCS canonicalization discrepancy, anti-rollback bypass, path traversal in URI/installer/mirror, or malicious `.vxpkg` behavior).
3. Minimal reproduction steps or proof-of-concept test case.

## Response Targets

| Milestone | Target Window |
| :--- | :--- |
| Initial Acknowledgment | Within 24 business hours |
| Triage & Severity Classification | Within 72 hours |
| Critical / High Remediation (incl. skill revocation & sequence bump) | Within 24–72 hours for registry supply-chain issues; 7–14 days for client/CLI |
| Coordinated Public Disclosure | Up to 90 days (or earlier upon patch release) |

## Key Custody Policy

Private Ed25519 signing keys (`*.key`) must **never** be committed to this repository. Only public keys (`registry/keys/hub-root.pub` and `registry/keys/authors/*.pub`) are stored in Git.
