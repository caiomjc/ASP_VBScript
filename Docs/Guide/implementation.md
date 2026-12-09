# Implementation summary

What was delivered for the MedLegacy Classic ASP security lab (US-01 through US-07).

Plans: [`../Plans/`](../Plans/). Backlog: [`../Backlog/`](../Backlog/). Reference SDD: [`../Reference/`](../Reference/).

## Application layout (`src/`)

| Path | Role |
| :--- | :--- |
| `portal_vulnerable.asp` | Baseline with intentional `[VULN: SEC-*]` demo paths |
| `portal_secure.asp` | Remediated twin with `[FIX: SEC-*]` controls |
| `includes/md5.inc.asp` | Pure VBScript MD5 for vulnerable login |
| `web.config` | Default documents; `httpOnlyCookies` |
| `reports/*.txt` | Sample lab report files for US-04 |

## Stories delivered

| Story | Feature | Vulnerable focus | Secure focus |
| :--- | :--- | :--- | :--- |
| US-01 | Base portal + DB | Shared UI shell, ADO connection | Same structure |
| US-02 | Login / session | SQLi login, MD5, role cookie, open redirect, error leak | Parameterized auth, salted SHA-256, session role, `SafeLocalRedirect` |
| US-03 | Profile | Stored/reflected XSS, no CSRF, missing `Response.End` | HTMLEncode, CSRF token, scoped updates |
| US-04 | Lab reports | IDOR list/download, path traversal via `file=` | Patient-scoped queries, DB filename only |
| US-05 | Watermark | `WScript.Shell` + `cmd.exe` injection | RegExp allowlist + FSO audit log |
| US-06 | Claim XML | Legacy `MSXML2.DOMDocument` XXE, raw output | `DOMDocument.6.0` + `ProhibitDTD`, encoded fields |
| US-07 | Clinic status | Unconstrained `ServerXMLHTTP` SSRF | Exact HTTPS URL allowlist |

## SEC marker map

| ID | Theme | Typical vulnerable demo | Typical secure fix |
| :--- | :--- | :--- | :--- |
| SEC-01 | SQL injection | Dynamic SQL login | Parameterized queries |
| SEC-02 | XSS | Unencoded profile / claim / query fields | `Server.HTMLEncode` |
| SEC-03 | Path traversal | Join `file=` onto `reports\` | Filename from DB + extension allowlist |
| SEC-04 | AuthZ / control flow | Missing `Response.End`, IDOR | Session scoping + `End` after redirect |
| SEC-05 | CSRF | Profile POST without token | Session CSRF token |
| SEC-06 | Command injection | Shell watermark | No shell; FSO + input RegExp |
| SEC-07 | XXE | Externals enabled | Prohibit DTD / externals |
| SEC-08 | Client role | `UserRole` cookie | `Session("UserRole")` only |
| SEC-09 | Weak crypto / info leak | MD5 + SQL error detail | Salted SHA-256; generic errors |
| SEC-10 | Redirect / SSRF | Open `returnUrl`; arbitrary clinic URL | Local redirect; clinic allowlist |

## UI modules (logged-in cards)

Order on both portals: auth → dashboard → profile → reports → diagnostics → claims → clinic status → admin tools.

## Database & scripts

- [`../Scripts/setup.sql`](../Scripts/setup.sql) — schema, seed patients/reports, MD5 and salted hashes  
- [`../Scripts/create-sql-login-lab.sql`](../Scripts/create-sql-login-lab.sql) — Mixed Mode lab login `MedLegacyApp`

## How to verify

1. Follow [setup.md](./setup.md).  
2. Run matrices in [testing.md](./testing.md).
