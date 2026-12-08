# EPIC-01: Portal Foundation, Authentication & Session Control

**Goal:** Establish the base solution structure inside `src/`, SQL Server (`MedLegacyDB`) connectivity, shared HTML/CSS layout, and authentication, session, and redirect mechanisms.
**Target Solution Folder:** `src/`
**Technical References:** `@Docs/Reference/sdd-medlegacy-lab.md` (Sections 1 and 3.4 Module A) and `@Docs/Reference/vulnerabilities-reference.md`.

---

## Feature 1.1: Base Structure, Layout & Database Connectivity

### US-01: Base Files Setup & Shared UI Layout
**As a** developer / security analyst,
**I want** to create the initial `.asp` files, supporting assets, and standard visual layout inside `src/`,
**So that** `src/portal_vulnerable.asp` and `src/portal_secure.asp` share the exact same interface while strictly enforcing VBScript syntax guardrails.

#### Acceptance Criteria:
- [ ] Create `src/portal_vulnerable.asp` and `src/portal_secure.asp`, both starting strictly with `<% Option Explicit %>` on line 1.
- [ ] Create the `src/reports/` directory containing dummy report files (`src/reports/lab_report_101.txt`, `src/reports/lab_report_102.txt`, and `src/reports/lab_report_103.txt`) for download testing.
- [ ] Create `src/README.md` with quick IIS / IIS Express setup instructions (pointing the site root to `src/`) and test credentials from `Docs/Scripts/setup.sql`.
- [ ] Configure the OLEDB/ODBC connection string for `MedLegacyDB` (`localhost\SQLEXPRESS`) with safe object cleanup (`Set conn = Nothing`).
- [ ] Ensure both `.asp` files share the exact same embedded CSS (clean medical portal UI) with a subtle banner indicating the active mode (*Vulnerable Baseline* vs. *Remediated Secure*).

---

## Feature 1.2: Authentication, Session Management & Redirects

### US-02: Login, Role Control & Post-Login Redirect
**As a** patient or portal administrator,
**I want** to log in with my email and password and be redirected to my requested destination,
**So that** I can access my medical records according to my permission level.

#### Acceptance Criteria — Vulnerable Version (`src/portal_vulnerable.asp`):
- [ ] **[VULN: SEC-01]** Concatenate `Request.Form("email")` and the MD5 password hash directly into the SQL query (`SELECT * FROM Patients WHERE Email = '...' AND PasswordHash = '...'`).
- [ ] **[VULN: SEC-09]** Use weak MD5 hashing for password verification and, on database errors (`Err.Number <> 0`), print raw `Err.Description` and the full SQL query string to the browser.
- [ ] **[VULN: SEC-08]** Store the user role in a plain client cookie (`Response.Cookies("UserRole") = rs("Role")`) and trust `Request.Cookies("UserRole")` to render administrative panels.
- [ ] **[VULN: SEC-10]** Redirect directly to `Request.QueryString("returnUrl")` without validating local relative paths or domains.

#### Acceptance Criteria — Secure Version (`src/portal_secure.asp`):
- [ ] **[FIX: SEC-01]** Use `ADODB.Command` with `CommandType = 1` and typed parameters (`CreateParameter` with `adVarChar`) for email and password lookup.
- [ ] **[FIX: SEC-09]** Verify passwords using salted SHA-256 (`<salt>:<sha256_hex>`), catch database errors without exposing technical details to the client, and enforce `HttpOnly` and `Secure` cookie flags.
- [ ] **[FIX: SEC-08]** Store `Session("PatientId")` and `Session("UserRole")` strictly on the server, ignoring any client-side role cookies.
- [ ] **[FIX: SEC-10]** Validate `returnUrl` before redirecting, allowing only local relative paths (`Left(url, 1) = "/"` and `Left(url, 2) <> "//"`), always followed immediately by `Response.End`.
