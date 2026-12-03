# Changelog

All notable changes to **Digital Control+ Server** are documented in this file.

## [1.1.0] - 2026-11-23

### Added
- **Registered Cars Management Tab** in the System Tray Control Panel:
  - View all registered cars, paired phone count & device names, waiting commands, first-registered time, and live last-seen status (`Online now`, `5m ago`, `14d ago`).
  - Set friendly admin nicknames/labels per car (stored via automatic SQLite schema v2 migration adding `cars.admin_note`).
  - Remove individual cars or bulk-clean inactive cars (`> 7 / 30 / 60 / 90 days`).
- **Automatic Server Access Mode Discovery** on `GET /api/v1/health`:
  - Returns `product`, `accessMode` (`"open"` | `"private"`), and `requiresPassword` (`true` | `false`) so client apps know when to prompt for a server password.
- **Structured `401` Error Codes** for Private Mode:
  - Returns `"code": "SERVER_PASSWORD_REQUIRED"` (missing password) and `"code": "INVALID_SERVER_PASSWORD"` (wrong password) so client apps can prompt cleanly instead of showing raw HTTP 401 errors.
- **Client Integration Contract**: Added [CLIENT_HANDOFF.md](CLIENT_HANDOFF.md) detailing the `Digital Control+` rename, Open vs. Private Server Password UX flow, and `404 CAR_NOT_REGISTERED` self-healing behavior.
- Added automated integration test coverage for car management (`list`, `set note`, `prune inactive`, `delete`) and `v1.1.0` health/401 discovery fields (`13/13` tests passing).

### Changed
- **Project Renamed to `Digital Control+ Server`**:
  - Updated branding, Windows Service (`DigitalControlPlusService`), data folder (`%ProgramData%\DigitalControlPlus`), Start Menu / Installed Apps entries, and installer/portable filenames (`DigitalControlPlus-Setup.exe`, `DigitalControlPlus-Portable-win-x64.zip`).
  - Seamless automatic migration from prior `Digital Connect+ Server` v1.0.x installations (stops legacy service, migrates `%ProgramData%\DigitalConnectPlus` → `%ProgramData%\DigitalControlPlus`, preserves SQLite DB, certificates, and settings).
- **Simplified Access & Protection UI**:
  - Streamlined to two clear server access modes: **Open Server** (default — zero password, full per-car Bluetooth `PairingGrant` + E2EE isolation) and **Private Server** (simple fixed Server Password / Invite Code chosen by the admin, never auto-scrambled).

## [1.0.0] - 2026-11-22

### Added
- Initial AI-made release of the self-contained `.NET 10` Zero-Trust E2EE Relay Server (Windows Service + System Tray Control Panel + embedded WAL-mode SQLite + single-file Windows installer & in-place updater).
- Full NIST P-256 (`secp256r1`) SPKI DER + ASN.1 DER `SHA256withECDSA` verification across all 7 `GEN5W-*-V1` canonical signing strings, TOFU car key pinning, and car-signed `PairingGrant` verification.
- Strict 5-minute TTL, instant event-driven long-polling (`waitSeconds` up to 15s), atomic cancellation (`DELETE /api/v1/commands/{id}`), and 15-second background maintenance sweeper.
- Guided Tray Control Panel with one-click **Test Connection**, blank default domain, Windows Certificate Store picker, built-in Let's Encrypt ACMEv2 auto-renewal, and Gen5W Android 4.4.2 TLS 1.2 + TLS 1.3 compatibility.
- Fixed Windows Named Pipe admin impersonation check (`TrayIpcServer` / `AdminIpcClient`).
