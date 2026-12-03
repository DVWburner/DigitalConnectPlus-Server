# Digital Control+ Server

> **Note:** This project was built with AI (Google Antigravity).

**Digital Control+ Server** (`v1.1.0`) is a self-contained **.NET 10** Zero-Trust End-to-End Encrypted (E2EE) Relay Server for **Digital Control+** (in-car Android 4.4.2 head-unit daemon + Android & iOS companion apps).

It runs natively on Windows as a resilient **Windows Service** (`DigitalControlPlusService`) paired with an intuitive **System Tray Control Panel** (`DigitalControlPlus.Tray.exe`), backed by an embedded WAL-mode **SQLite** database (`%ProgramData%\DigitalControlPlus\data\digitalconnect.db`) with zero external database dependencies.

---

## Key Highlights

- **100% Zero-Trust E2EE Blind Relay**:
  - Never stores or requests VINs or hardware serial numbers.
  - Verifies NIST P-256 (`secp256r1` / `prime256v1`) 91-byte X.509 SPKI DER public keys and ASN.1 DER `SHA256withECDSA` signatures across all **7 `GEN5W-*-V1|...` canonical strings**.
  - Enforces **Trust-On-First-Use (TOFU)** car key pinning, car-signed `PairingGrant` verification (`GEN5W-GRANT-V1`), ±90s clock-skew bounds, and 5-minute poll nonce replay protection.
  - Relays `e2ee` command envelopes and `encryptedTelemetry` blobs opaquely without ever decrypting or mutating signed fields.
- **Simple Two-Mode Server Access (`Open` vs. `Private Password`)**:
  - **Open Server** (`device_pop_only`): Anyone with your Server URL can link their car and Bluetooth-paired phone(s). Cryptographic key pinning and Bluetooth `PairingGrant` keep every vehicle 100% isolated.
  - **Private Server** (`shared_token`): Set any memorable fixed Server Password / Invite Code to gatekeep access to your server. Exposes `"requiresPassword": true` on `/api/v1/health` and returns `"code": "SERVER_PASSWORD_REQUIRED"` / `"INVALID_SERVER_PASSWORD"` on `401` so client apps prompt cleanly when needed.
- **Built-In Server Car Management**:
  - View all registered cars, paired phone names, waiting commands, and last-seen status (`Online now`, `5m ago`, `14d ago`).
  - Label cars with friendly nicknames, remove individual cars, or bulk-clean inactive cars (`> 7 / 30 / 60 / 90 days`).
- **Strict 5-Minute TTL, Instant Long-Polling, & Atomic Cancellation**:
  - Generation-numbered in-memory wait channels wake waiting `POST /api/v1/car/poll` requests (`waitSeconds` up to 15s) in milliseconds when `POST /api/v1/commands` arrives.
  - Enforces a strict 5-minute (`300s`) command timeout lazily on reads/polls/cancels and via a 15-second background sweeper (plus automatic pruning of >24h terminal commands and >10m nonces).
- **Guided Setup, Blank Default Domain, Windows Cert Store, & Let's Encrypt Auto-Renewal**:
  - `PublicUrl` starts completely blank (`""`) — enter the domain you purchased in the Tray Control Panel and click **Test Connection**.
  - Supports **Let's Encrypt ACMEv2 Auto-Renew**, **Windows Certificate Store** (auto-matching renewals), **PFX files**, or **Behind Reverse Proxy / Firewall** (auto-detecting LAN gateway IPs).
  - **Gen5W Android 4.4.2 KitKat TLS Compatibility**: Serves `TLS 1.2` + `TLS 1.3` with `prime256v1` (`secp256r1`) & `secp384r1` curves, full intermediate chains, and zero HTTP redirects on `/api/v1/*`.
- **Single-File Distribution & Seamless In-Place Upgrades**:
  - Distribute `dist\DigitalControlPlus-Setup.exe` — running a newer version over an existing install (including earlier `Digital Connect+` v1.0 installs) automatically migrates and preserves your SQLite DB, certificates, and settings.

---

## Quick Start

1. Run **`dist\DigitalControlPlus-Setup.exe`** (supports `/silent` and `/uninstall`).
2. Open **Digital Control+ Server** from the Windows taskbar tray:
   - **Connection & SSL**: Enter your domain name and select your connection style (*Let's Encrypt*, *Behind Firewall / Reverse Proxy*, or *Existing Windows Certificate*).
   - **Access & Protection**: Keep **Open Server** or switch to **Private Server** and set a Server Password.
   - Click **Save Changes**, then click **Test Connection** in the top bar.

See [CLIENT_HANDOFF.md](CLIENT_HANDOFF.md) for the complete client-side integration contract.
