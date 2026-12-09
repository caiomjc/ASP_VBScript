# Lab setup

Educational Classic ASP security lab (**MedLegacy**). **Do not deploy to production.**

Application code lives in [`../../src/`](../../src/).

## Prerequisites

1. **Windows** with **IIS** and **Classic ASP** enabled  
   (`Turn Windows features on or off` → IIS → Application Development → ASP).
2. **SQL Server Express** (e.g. `localhost\SQLEXPRESS`).
3. Run the database script: [`../Scripts/setup.sql`](../Scripts/setup.sql) to create `MedLegacyDB` and seed data.

## IIS / IIS Express setup

1. Point the site or virtual directory **physical path** to the `src/` folder.
2. Default documents are set in `src/web.config` (`portal_vulnerable.asp`, `portal_secure.asp`).
3. **SQL auth:** run [`../Scripts/create-sql-login-lab.sql`](../Scripts/create-sql-login-lab.sql), then **restart** the Windows service `SQL Server (SQLEXPRESS)` so Mixed Mode takes effect. Portal constants already use `MedLegacyApp` / `ChangeMe_LabOnly123!`.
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

## Session cookies (`web.config`)

`src/web.config` sets `httpOnlyCookies="true"`. Set `requireSSL="true"` when you host over HTTPS only.
