# Changelog

## 0.1.8 - 2026-12-16

- Update transitive dependencies to their patched versions: cross-spawn 7.1.2, hono 4.13.27 and @hono/node-server 2.1.13 (security fixes published by those projects). No API or behaviour changes.

## 0.1.7 - 2026-12-15

- `idemcore_verify_receipt` and `idemcore_verify_audit` also check receipt versions r3 (image attachments), r4 (log v2 chain), r5-draft (N1 profile pins) and r6-draft, with the same rules as the issuing API and the idemcore CLI 0.3.x. A receipt of an unknown version is still rejected.
- Publish workflow builds before testing (the stdio test runs the built server).

## 0.1.6 - 2026-12-10

- Harden file path handling: `idemcore_verify_audit` and `idemcore_verify_receipt` (`log_path`) read files only from `IDEMCORE_AUDIT_DIR` (default: `IDEMCORE_EXPORT_DIR`), given as names relative to it; file errors are generic.
- `idemcore_export_audit` also returns the saved `file` name.
