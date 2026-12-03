# Client Agent Handoff Contract — Digital Control+ (`v1.1`)

> **Copy and paste this entire document directly to the Client Agent** working on the **Digital Control+** Car Head-Unit app (Android 4.4.2 KitKat), Android Phone app, and iOS Swift Phone app. It is 100% self-contained.

---

## Summary of Changes for the Client Agent

1. **Global Project Rename -> `Digital Control+`**
   - Update all user-facing app titles, settings headers, pairing prompts, notifications, and references from *"Digital Connect+"* / *"Gen5W Digital Control"* (where branded) to **`Digital Control+`** (and refer to the relay backend as **`Digital Control+ Server`**).
   - **Do NOT change wire crypto constants** (`GEN5W-*-V1|...` canonical signing prefixes, `X-Gen5W-Phone-Signature` header name, or `/api/v1/*` paths) — those stay 100% unchanged so existing paired keys and servers remain wire-compatible!

2. **No Username/Password Accounts & No Random Per-User Invite Tokens**
   - Do **not** implement `/api/v1/auth/register`, `/api/v1/auth/login`, or account login UIs.
   - Instead, **Digital Control+ Server** supports **only two operator access modes**:
     1. **Open Server** (`accessMode: "open"`, `requiresPassword: false`) — Zero password needed. Anyone who enters the Server URL in their car and phone apps can register their car and connect their Bluetooth-paired phone(s). Vehicle isolation is enforced 100% cryptographically via Car TOFU P-256 key pinning + Car-signed Bluetooth `PairingGrant` (`GEN5W-GRANT-V1`) + E2EE.
     2. **Private Server** (`accessMode: "private"`, `requiresPassword: true`) — The server owner sets a simple, fixed **Server Password** (e.g., `mygarage2026`) on the server to prevent unknown cars from registering. Clients send this password via `Authorization: Bearer <serverPassword>`.

3. **Smart "Prompt Only When Needed" Server Password UX**
   - Remove technical jargon like *"Optional Server / Account Bearer Token"* from primary settings screens!
   - By default, ask the user **only for the Server URL** (e.g., `https://remote.ioniqthemes.com`).
   - Discover automatically whether a password is needed (via `GET /api/v1/health` and/or HTTP `401` error codes below), and **only prompt for a "Server Password" when connecting to a Private Server**!

---

## Exact Client Protocol & UX Contract

### 1. Discovering Open vs. Private Mode (`GET /api/v1/health`)

`GET /api/v1/health` is always public (never requires `Authorization`) and now returns `accessMode` and `requiresPassword`:

```http
GET /api/v1/health HTTP/1.1
Accept: application/json
```

**Response `200 OK` (Open Server):**
```json
{
  "ok": true,
  "service": "gen5w-digital-control-relay",
  "product": "Digital Control+ Server",
  "version": "1.1.0",
  "accessMode": "open",
  "requiresPassword": false,
  "timeMs": 1795483200000
}
```

**Response `200 OK` (Private Server):**
```json
{
  "ok": true,
  "service": "gen5w-digital-control-relay",
  "product": "Digital Control+ Server",
  "version": "1.1.0",
  "accessMode": "private",
  "requiresPassword": true,
  "timeMs": 1795483200000
}
```

*(Backward compatibility note: If connecting to an older `1.0.0` server that omits `requiresPassword`, treat `requiresPassword` as `false` initially and rely on the `401` handling in Step 3 below.)*

---

### 2. Sending the Server Password (`Authorization` Header)

- When the user enters a **Server Password** for a given Server URL:
  - Trim leading/trailing whitespace (`password.trim()`).
  - Persist it securely per Server URL on the device (Android EncryptedSharedPreferences / Keystore, iOS Keychain, Car local protected prefs).
  - Attach it on all `/api/v1/*` calls (except `/api/v1/health`):
    ```http
    Authorization: Bearer <serverPassword>
    ```
- When no Server Password is set (or on an **Open Server**), omit the `Authorization` header (note: if a saved `Authorization: Bearer ...` header is sent to an Open Server, the server harmlessly ignores it).

---

### 3. Handling `401 Unauthorized` & Dynamic Mode Switches

A server administrator may switch a live server from **Open** to **Private** (or change the Server Password) at any time. All `/api/v1/*` endpoints return structured JSON on `401 Unauthorized`:

1. **Missing Password on a Private Server (`401 Unauthorized`):**
   ```json
   {
     "ok": false,
     "code": "SERVER_PASSWORD_REQUIRED",
     "error": "This Digital Control+ Server is private. Enter the Server Password to connect."
   }
   ```
2. **Wrong / Changed Password on a Private Server (`401 Unauthorized`):**
   ```json
   {
     "ok": false,
     "code": "INVALID_SERVER_PASSWORD",
     "error": "Incorrect Server Password."
   }
   ```

#### Required Client Behavior (Phone & Car Apps):

1. **When User Enters/Saves a Server URL in Settings:**
   - Normalize URL (`https://...`, strip trailing `/`).
   - Call `GET <serverUrl>/api/v1/health` (`followRedirects = false`):
     - If `requiresPassword == false`: Save URL and proceed immediately (`POST /api/v1/cars/register` on Car, or `GET /api/v1/commands` on Phone) **without** asking for a password!
     - If `requiresPassword == true` and no password is saved yet (or if testing the saved password against `/api/v1/cars/register` or `/api/v1/commands` returns `401`): Pop up a clean modal dialog:
       - **Title:** `Private Server Password`
       - **Prompt:** `This server requires a password to connect.` (or `Incorrect server password — please try again.` when `code == "INVALID_SERVER_PASSWORD"`)
       - **Input:** Single plain/toggleable password field (not username + password!) + **Connect** / **Cancel**.
   - Also keep a subtle **"Change / Clear Server Password"** option in the server settings view in case the user wants to edit it manually later.

2. **Background Poller Behavior on the Car Head Unit (`CarRemoteRelayWorker`) & Phone:**
   - **CRITICAL:** If `POST /api/v1/car/poll` or `POST /api/v1/cars/register` receives `401` with `code == "SERVER_PASSWORD_REQUIRED"` or `code == "INVALID_SERVER_PASSWORD"` (or any `401` when `GET /api/v1/health` reports `requiresPassword == true`):
     - **Pause tight background retries** (back off until user opens settings or enters the password so the car does not spam `401` requests against the `40 req/min/car` / `100 req/min/IP` rate limits!).
     - Display a clear human-readable status in the UI instead of raw `"Server HTTP 401"`:
       - Missing password -> **`Password Required — Tap to Enter Server Password`**
       - Wrong password -> **`Incorrect Server Password — Tap to Update`**

3. **Bluetooth Pairing Convenience Sync (Recommended):**
   - During local in-car Bluetooth pairing / sync between the Phone app and the Car Head-Unit app:
     - If either side already has a configured `serverUrl` (and optional `serverPassword`), allow syncing `(serverUrl, serverPassword)` over the authenticated local Bluetooth session so the user only has to type the URL and Server Password **once** on their phone rather than typing on the car's dashboard keyboard!

---

### 4. Server-Side Car Cleanup Recovery (`404 CAR_NOT_REGISTERED`)

**Digital Control+ Server** now includes a **Registered Cars** admin panel allowing server operators to remove stale/inactive cars from the database.
- Verify your Car Head-Unit daemon (`CarRemoteRelayWorker`) preserves this exact rule:
  - Whenever `POST /api/v1/car/poll` returns **`HTTP 404`** (`{"ok": false, "error": "CAR_NOT_REGISTERED"}`), the car immediately invokes **`POST /api/v1/cars/register`** (sending its pinned `carId`, `carPublicKey`, and current `authorizedPhones` list) before resuming polling.
  - This guarantees that if an active car is ever cleaned up on the server, it heals itself automatically on the very next poll with zero user intervention!

---

## Quick Wire Reference (Unchanged Core E2EE & ECDSA Contract)

All 7 `GEN5W-*-V1` ASN.1 DER `SHA256withECDSA` (`secp256r1` / NIST P-256, 91-byte X.509 SPKI DER Base64) signatures and endpoints remain unchanged:

| Endpoint | Auth Header (Private Mode Only) | ECDSA Signature |
|---|---|---|
| `GET /api/v1/health` | *None (Always Public)* | *None* |
| `POST /api/v1/cars/register` | `Authorization: Bearer <password>` | `carSignature`: `GEN5W-CAR-REG-V1\|{carId}\|{carFpHex}\|{timestampMs}` + each phone `GEN5W-GRANT-V1\|{carId}\|{phoneId}\|{phoneFpHex}\|{pairedAtMs}` |
| `POST /api/v1/commands` | `Authorization: Bearer <password>` | `phoneSignature`: `GEN5W-ENV-V1\|{commandId}\|{carId}\|{phoneId}\|{issuedAtMs}\|{expiresAtMs}\|{boxDigestHex}` (+ `pairingProof` `GEN5W-GRANT-V1`) |
| `GET /api/v1/commands?carId=...&phoneId=...&ts=...` | `Authorization: Bearer <password>` | Header `X-Gen5W-Phone-Signature`: `GEN5W-STATUS-V1\|{carId}\|{phoneId}\|{ts}` |
| `DELETE /api/v1/commands/{commandId}?carId=...&phoneId=...&ts=...` | `Authorization: Bearer <password>` | Header `X-Gen5W-Phone-Signature`: `GEN5W-CANCEL-V1\|{commandId}\|{carId}\|{phoneId}\|{ts}` |
| `POST /api/v1/car/poll` | `Authorization: Bearer <password>` | `carSignature`: `GEN5W-POLL-V1\|{carId}\|{timestampMs}\|{nonce}` |
| `POST /api/v1/car/ack` | `Authorization: Bearer <password>` | `carSignature`: `GEN5W-ACK-V1\|{commandId}\|{carId}\|{ok?"1":"0"}\|{executedAtMs}\|{sha256HexUtf8(message)}` |

### Default Server Rate Limits (Keep Client Polling Below These)
- **Per-Car Limit:** `40 requests / minute` (Car long-polls every ~12s = ~5 req/min; Phone polls every 3s while a command is `QUEUED` = 20 req/min, or every 10s+ idle = <=6 req/min).
- **Per-IP Limit:** `100 requests / minute`.
- **Command Timeout:** Strict `300,000 ms` (5 minutes) server-side TTL; max `20` active `QUEUED` commands per car; max `262,144` bytes (256 KB) HTTP body; `followRedirects = false`.
