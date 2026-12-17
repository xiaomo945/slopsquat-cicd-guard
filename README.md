# SlopSquat & CI/CD Guard (Offline Ed25519)

Protect your AI-assisted codebase in **VS Code**, **Cursor**, **Windsurf**, and **Claude Code** against phantom AI-hallucinated dependencies (`ETARGET` / Slopsquatting), risky copyleft licenses, unpinned GitHub Actions tags, and `pull_request_target` script injections.

## Free Local IDE Diagnostics (Included)

As soon as you open or save `package.json`, `requirements.txt`, or `.github/workflows/*.yml`:

- **Dependency Pinning & License Linter**: Flags `*` / `latest` / unpinned version strings and explicit `GPL` / `AGPL` copyleft declarations inline.
- **GitHub Actions Security Linter**: Highlights third-party `uses:` steps lacking immutable 40-char commit SHAs (e.g. `actions/checkout@v4`), `permissions: write-all`, `pull_request_target` fork checkouts, and untrusted `${{ github.event... }}` shell interpolations.

## Pro Batch Registry, OSV CVE & SARIF Export (Offline Ed25519 Unlock)

Unlock Pro batch checks with an offline Ed25519 license key (**`VB1` $49** VibeShip Guard Pro or **`BP1` $149** All-Access B2B Suite Pass — zero recurring fee):

- **Read-Only Registry & Age Check**: Queries official `registry.npmjs.org` and `pypi.org` JSON endpoints (zero proprietary source code uploaded) to block nonexistent `404` / `ETARGET` phantom packages and newly created packages under 14 days old.
- **OSV.dev Batch CVE Audit**: Cross-checks resolved versions against `api.osv.dev/v1/querybatch`.
- **PR Checklist & SARIF 2.1.0 Export**: Writes `.slopsquat-audit/SLOPSQUAT_PR_FIX_CHECKLIST.md` and `SLOPSQUAT_AUDIT.sarif.json` locally into your workspace.

Get your Pro key or explore companion tools:
- Browser-Local Security Suite: https://tryouraitools.com/tools/vibecheck-rls-claude-audit/
- All-Access Offline Dev & Compliance Kits (`BP1` / `VB1`): https://tryouraitools.com/kit/
