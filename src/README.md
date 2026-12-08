# MedLegacy Patient Portal (`src/`)

Educational Classic ASP security lab. **Do not deploy to production.**

## Prerequisites

1. **Windows** with **IIS** and **Classic ASP** enabled  
   (`Turn Windows features on or off` → IIS → Application Development → ASP).
2. **SQL Server Express** (e.g. `localhost\SQLEXPRESS`).
3. Run the database script: [`../Docs/Scripts/setup.sql`](../Docs/Scripts/setup.sql) to create `MedLegacyDB` and seed data.

## IIS / IIS Express setup

1. Point the site or virtual directory **physical path** to this `src/` folder.
2. Add default documents if needed: `portal_vulnerable.asp`, `portal_secure.asp`.
3. Ensure the app pool identity can reach SQL Server (Windows auth) or set SQL credentials in the `.asp` files.

## Database connection

Edit constants at the top of `portal_vulnerable.asp` / `portal_secure.asp`:

| Constant | Default |
| :--- | :--- |
| `DB_SERVER` | `localhost\SQLEXPRESS` |
| `DB_NAME` | `MedLegacyDB` |
| `DB_USE_WINDOWS_AUTH` | `True` |

Set `DB_USE_WINDOWS_AUTH = False` and fill `DB_UID` / `DB_PWD` for SQL authentication.

## Test accounts (from `setup.sql`)

| Email | Password | Role | Hash style |
| :--- | :--- | :--- | :--- |
| `alice.johnson@medlegacy.local` | `Password123!` | Patient | MD5 (vulnerable flow) |
| `bob.smith@medlegacy.local` | `Password123!` | Patient | MD5 |
| `dr.claire@medlegacy.local` | `Password123!` | Admin | Salted SHA-256 |

## URLs

- Vulnerable baseline: `http://localhost:<port>/portal_vulnerable.asp`
- Remediated secure: `http://localhost:<port>/portal_secure.asp`

US-01 provides layout and DB helpers only; full login behavior is added in US-02.