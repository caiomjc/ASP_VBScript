# MedLegacy Patient Portal (`src/`)

Educational Classic ASP security lab. **Do not deploy to production.**

## Prerequisites

1. **Windows** with **IIS** and **Classic ASP** enabled  
   (`Turn Windows features on or off` → IIS → Application Development → ASP).
2. **SQL Server Express** (e.g. `localhost\SQLEXPRESS`).
3. Run the database script: [`../Docs/Scripts/setup.sql`](../Docs/Scripts/setup.sql) to create `MedLegacyDB` and seed data.

## IIS / IIS Express setup

1. Point the site or virtual directory **physical path** to this `src/` folder.
2. Default documents are set in `web.config` (`portal_vulnerable.asp`, `portal_secure.asp`).
3. **SQL auth:** run [`../Docs/Scripts/create-sql-login-lab.sql`](../Docs/Scripts/create-sql-login-lab.sql), then **restart** the Windows service `SQL Server (SQLEXPRESS)` so Mixed Mode takes effect. Portal constants already use `MedLegacyApp` / `ChangeMe_LabOnly123!`.
4. Install [Microsoft OLE DB Driver for SQL Server](https://learn.microsoft.com/sql/connect/oledb/oledb/installing-oledb-driver-for-sql-server) if needed.

## Database connection

| Constant | Lab default |
| :--- | :--- |
| `DB_SERVER` | `localhost\SQLEXPRESS` |
| `DB_NAME` | `MedLegacyDB` |
| `DB_USE_WINDOWS_AUTH` | `False` |
| `DB_UID` / `DB_PWD` | `MedLegacyApp` / `ChangeMe_LabOnly123!` |

## Test accounts (from `setup.sql`)

| Email | Password | Role | Hash style |
| :--- | :--- | :--- | :--- |
| `alice.johnson@medlegacy.local` | `Password123!` | Patient | MD5 (vulnerable flow) |
| `bob.smith@medlegacy.local` | `Password123!` | Patient | MD5 |
| `dr.claire@medlegacy.local` | `Password123!` | Admin | Salted SHA-256 |

## URLs

- Vulnerable baseline: `http://localhost:<port>/portal_vulnerable.asp`
- Remediated secure: `http://localhost:<port>/portal_secure.asp`

## US-02 login testing

| Scenario | Vulnerable portal | Secure portal |
| :--- | :--- | :--- |
| Alice + `Password123!` | Success (MD5) | Invalid email or password (MD5 not accepted) |
| Dr. Claire + `Password123!` | Fails unless SQLi bypass | Success (salted SHA-256) |
| Set browser cookie `UserRole=Admin` (no login) | Admin panel appears | Admin panel hidden |
| Login with `returnUrl=https://evil.example` | Redirects to external URL (open redirect) | Redirects to local dashboard only |
| DB / SQL error on login | Error text + SQL shown | Generic message |

**Open redirect lab:** sign in on the vulnerable portal with  
`portal_vulnerable.asp?returnUrl=https://example.com` in the query string (hidden field preserves it).

## US-03 profile testing

After login, the **My profile & medical notes** card appears.

| Scenario | Vulnerable portal | Secure portal |
| :--- | :--- | :--- |
| Alice notes contain `<script>…</script>` | Stored XSS executes in the browser | Script shown as plain text |
| Open `?msg=<script>alert(1)</script>` while logged in | Reflected XSS | Encoded / no script execution |
| Save profile without CSRF token (external HTML POST) | Update succeeds | Rejected (“Invalid or expired form submission”) |
| Profile save when logged in | Updates email / notes | Updates only with matching `csrf_token` |

## US-04 lab report testing

After login, the **Lab reports** card lists downloads from `src/reports/`.

| Scenario | Vulnerable portal | Secure portal |
| :--- | :--- | :--- |
| Alice downloads report `101` | Success | Success |
| Alice opens download for `reportId=102` (Bob) | IDOR — Bob’s file/metadata reachable | 404 / not listed |
| Path traversal under `src/reports` | Can read other files under the site via `../` | Ignored — filename comes from DB only |
| Download URL with `file=` query | Joined onto physical `reports\` path | Not used |

**Traversal URL (IIS site root = `src/`):**  
`portal_vulnerable.asp?action=download&reportId=101&file=../web.config`

That leaves `reports/` and reads another file under the site root. Paths like `../../Docs/Scripts/setup.sql` often 404 under IIS because the app pool cannot read outside the site folder.

**IDOR URL:**  
`portal_vulnerable.asp?action=download&reportId=102&file=lab_report_102.txt` while logged in as Alice.

## US-05 watermark / diagnostics testing

After login, use **Report watermark & diagnostics**.

| Input | Vulnerable portal | Secure portal |
| :--- | :--- | :--- |
| `LAB-101-A` | Shell runs (`echo Watermarking …`) | Appends line to `src/reports/watermark_audit.log` |
| `LAB-101 & whoami` | Command injection via `cmd.exe` | Rejected by `^[A-Za-z0-9\-]{1,20}$` |
| Long / special chars | May still hit the shell | Rejected |

If vulnerable shows `WScript.Shell unavailable`, IIS is blocking that COM object — enable it for the lab app pool or test only the secure FSO path.

## US-06 XML claim importer testing

After login, use **Insurance claim XML importer**.

**Benign XML** (both portals should extract fields):

```xml
<Claim>
  <ClaimId>CLM-2025-88421</ClaimId>
  <DiagnosisCode>E11.9</DiagnosisCode>
</Claim>
```

| Scenario | Vulnerable portal | Secure portal |
| :--- | :--- | :--- |
| Benign claim above | Claim ID + diagnosis shown | Same, HTML-encoded |
| XXE `file:///c:/windows/win.ini` in `<ClaimId>` | Entity may expand into Claim ID | Parse fails / DTD prohibited |
| `<ClaimId><script>alert(1)</script></ClaimId>` | Script may run in page | Escaped as text |

**XXE probe (vulnerable only):**

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///c:/windows/win.ini">]>
<Claim>
  <ClaimId>&xxe;</ClaimId>
  <DiagnosisCode>TEST</DiagnosisCode>
</Claim>
```

## US-07 partner clinic status (SSRF) testing

After login, use **Partner clinic status**.

**Allowlisted URLs (secure portal only accepts these exact strings):**

- `https://partner-a.medlegacy.local/health` (fictional — DNS may fail; useful for allowlist reject/accept checks)
- `https://partner-b.medlegacy.local/status`
- `https://httpbin.org/get` (public smoke test if outbound HTTPS is allowed)

| Scenario | Vulnerable portal | Secure portal |
| :--- | :--- | :--- |
| `https://httpbin.org/get` | Fetches and shows body | Allowlisted — encoded body |
| `http://127.0.0.1/` | SSRF — may leak local response | Blocked (not allowlisted) |
| `http://169.254.169.254/latest/meta-data/` | SSRF probe (cloud metadata sim) | Blocked |
| `https://evil.example/health` | Fetches if reachable | Blocked |

Vulnerable posts any URL through `MSXML2.ServerXMLHTTP` with no allowlist. Secure requires an exact match to `CLINIC_ALLOW_*` before `open`/`send`.

## Session cookies (`web.config`)

`src/web.config` sets `httpOnlyCookies="true"`. Set `requireSSL="true"` when you host over HTTPS only.