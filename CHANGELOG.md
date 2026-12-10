# Changelog

## 0.1.6 - 2026-12-10

- Harden file path handling: `idemcore_verify_audit` and `idemcore_verify_receipt` (`log_path`) read files only from `IDEMCORE_AUDIT_DIR` (default: `IDEMCORE_EXPORT_DIR`), given as names relative to it; file errors are generic.
- `idemcore_export_audit` also returns the saved `file` name.
