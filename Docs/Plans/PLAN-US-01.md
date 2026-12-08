# PLAN-US-01: Base Files Setup & Shared UI Layout

**User Story:** US-01 (EPIC-01 Feature 1.1)  
**Scope:** Create initial `src/` artifacts, shared medical-portal chrome, and database connectivity helpers. **No authentication business logic** (deferred to [PLAN-US-02.md](./PLAN-US-02.md)).  
**References:** `Docs/Reference/SDD-Classic-ASP-Security-Lab.md` (Section 1, 3.2–3.3), `Docs/Scripts/setup.sql`, `Docs/Backlog/EPIC-01-foundation-and-auth.md`

---

## 1. Deliverables Summary

| Path | Action | Purpose |
| :--- | :--- | :--- |
| `src/portal_vulnerable.asp` | **Create** | Vulnerable baseline shell + DB helpers + shared UI (login form markup only; POST handler stub) |
| `src/portal_secure.asp` | **Create** | Secure baseline shell + DB helpers + **identical** UI (same as vulnerable) |
| `src/reports/lab_report_101.txt` | **Create** | Dummy CBC report for Alice (PatientId 1, ReportId 101) |
| `src/reports/lab_report_102.txt` | **Create** | Dummy lipid panel for Bob (PatientId 2, ReportId 102) |
| `src/reports/lab_report_103.txt` | **Create** | Dummy screening report for Dr. Claire (PatientId 3, ReportId 103) |
| `src/README.md` | **Create** | IIS / IIS Express setup (site root = `src/`), DB script pointer, test accounts |

**Do not create or modify** any other files under `src/` in this story.

---

## 2. VBScript Guardrails Compliance Matrix (Section 1)

Every `.asp` file produced in this story MUST satisfy all seven rules. Implementation checklist:

| # | Rule | How US-01 applies it |
| :--- | :--- | :--- |
| 1 | `Option Explicit` line 1; `Dim` all variables | First line of both `.asp` files; all server blocks declare locals at top of scope |
| 2 | `Set` for objects; cleanup | `GetDbConnection` returns `ADODB.Connection`; `Finally`-style blocks close and `Set ... = Nothing` |
| 3 | No short-circuit `And`/`Or` on recordsets | Any RS check uses nested `If` (e.g. connection open test) |
| 4 | Sub vs Function parentheses | `Call CloseDbConnection(conn)` if defined as Sub; `connStr = BuildConnectionString()` for Functions |
| 5 | Null-safe strings | Any preview output uses `Server.HTMLEncode(val & "")` (minimal in US-01; login errors come in US-02) |
| 6 | `Response.End` after redirects | US-01 may only redirect stub for `?action=logout` placeholder; still pair with `Response.End` |
| 7 | Explicit `Request` collections | Stubs use `Request.QueryString("returnUrl")` only where markup needs it; no `Request("key")` |

---

## 3. Shared Constants & Connection (`src/portal_*.asp` — server header block)

Both files share the **same** constant names and connection string (duplicate inline per file for side-by-side lab clarity; do not use includes in US-01 unless both files include the same snippet identically).

### 3.1 Connection string (OLE DB)

```vbscript
' MedLegacyDB per Docs/Scripts/setup.sql — adjust auth for local SQL Server
Const DB_PROVIDER = "SQLOLEDB"
Const DB_SERVER   = "localhost\SQLEXPRESS"
Const DB_NAME     = "MedLegacyDB"
Const DB_USE_WINDOWS_AUTH = True  ' If False, set DB_UID / DB_PWD below
Const DB_UID      = ""
Const DB_PWD      = ""
```

**`Function BuildConnectionString()`**

- If `DB_USE_WINDOWS_AUTH`, return:  
  `"Provider=" & DB_PROVIDER & ";Data Source=" & DB_SERVER & ";Initial Catalog=" & DB_NAME & ";Integrated Security=SSPI;"`
- Else:  
  append `User ID=` and `Password=` from `DB_UID` / `DB_PWD`.

### 3.2 Database helpers

| Name | Type | Variables (`Dim`) | Behavior |
| :--- | :--- | :--- | :--- |
| `GetDbConnection` | `Function` → `ADODB.Connection` | `Dim conn, connStr, errNum` | `Set conn = Server.CreateObject("ADODB.Connection")`, `connStr = BuildConnectionString()`, `conn.Open connStr`, on failure set `GetDbConnection = Nothing` (no SEC-09 leak styling in US-01; US-02 owns error UX) |
| `CloseDbConnection` | `Sub(conn)` | `Dim c` | If `Not conn Is Nothing` Then nested: if `conn.State = 1` then `conn.Close`, `Set conn = Nothing` |

**Object cleanup pattern (required after any future Execute in US-02):**

```vbscript
' Pattern documented for implementers — US-01 may only open/close in a smoke-test optional block
If Not rs Is Nothing Then
  If rs.State = 1 Then
    rs.Close
  End If
  Set rs = Nothing
End If
Call CloseDbConnection(conn)
```

### 3.3 Page-level variables (both portals — US-01)

Declare at top of main script scope (before HTML):

```vbscript
Dim conn
Dim pageModeBanner
Dim returnUrl
Dim isLoggedIn
Dim displayEmail
Dim userRoleDisplay
Dim adminPanelVisible
```

| Variable | US-01 initial value / source |
| :--- | :--- |
| `pageModeBanner` | `"Vulnerable Baseline"` vs `"Remediated Secure"` (hard-coded per file) |
| `returnUrl` | `Request.QueryString("returnUrl")` — if empty, default `""` for form hidden field |
| `isLoggedIn` | `False` (US-02 sets from Session) |
| `displayEmail` | `""` |
| `userRoleDisplay` | `""` |
| `adminPanelVisible` | `False` (US-02 drives; cookie vs session) |

**US-01 POST stub:** If `UCase(Request.ServerVariables("REQUEST_METHOD")) = "POST"` and `Request.Form("form_action") = "login"`, set a placeholder message variable `loginMessage = "Login handler implemented in US-02."` (encoded in HTML). No SQL in US-01.

---

## 4. HTML / CSS Layout Structure (identical byte-for-byte except banner text & form `action`)

Both `.asp` files MUST embed the **same** `<style>` block and DOM skeleton. Only these differ:

- `<title>` suffix: `| Vulnerable` vs `| Secure`
- Mode banner text and CSS class modifier (`.banner--vuln` vs `.banner--secure`)
- `<form action="portal_vulnerable.asp"` vs `portal_secure.asp"`
- File name in logout link (future)

### 4.1 Document outline

```html
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>MedLegacy Patient Portal | …</title>
  <style>/* see 4.2 */</style>
</head>
<body>
  <header class="site-header">…</header>
  <div class="mode-banner banner--vuln|banner--secure">…</div>
  <main class="container">
    <section id="auth-panel" class="card">…login form…</section>
    <section id="dashboard-panel" class="card hidden">…placeholder welcome…</section>
    <section id="admin-panel" class="card card--admin hidden">…placeholder admin…</section>
  </main>
  <footer class="site-footer">…</footer>
</body>
</html>
```

### 4.2 Embedded CSS (shared)

Design tokens:

- Background: `#f4f7fb`; primary: `#0d6e6e`; accent: `#e8f4f4`; danger banner vuln: `#fff3cd` / `#856404`; secure banner: `#d1e7dd` / `#0f5132`
- Font stack: `Segoe UI, system-ui, sans-serif`
- `.container { max-width: 960px; margin: 0 auto; padding: 1.5rem; }`
- `.card { background: #fff; border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,.08); padding: 1.25rem; margin-bottom: 1rem; }`
- `.hidden { display: none; }`
- Form: `.form-row { margin-bottom: .75rem; }`, `label` block, `input[type=email], input[type=password]` full width
- `.btn-primary { background: #0d6e6e; color: #fff; border: 0; padding: .5rem 1rem; border-radius: 4px; }`

### 4.3 Login form markup (static in US-01)

```html
<form method="post" action="portal_*.asp" id="login-form">
  <input type="hidden" name="form_action" value="login" />
  <input type="hidden" name="returnUrl" value="<%= Server.HTMLEncode(returnUrl & "") %>" />
  <div class="form-row">
    <label for="email">Email</label>
    <input type="email" id="email" name="email" required autocomplete="username" />
  </div>
  <div class="form-row">
    <label for="password">Password</label>
    <input type="password" id="password" name="password" required autocomplete="current-password" />
  </div>
  <button type="submit" class="btn-primary">Sign in</button>
</form>
```

Dashboard placeholder (shown when `isLoggedIn` — always hidden in US-01 unless manually toggled for layout QA):

- Heading: `Welcome, <%= Server.HTMLEncode(displayEmail & "") %>`
- Subtext: `Role: <%= Server.HTMLEncode(userRoleDisplay & "") %>`

Admin placeholder panel: heading `Administrator Tools` — content `Reserved for EPIC-01 US-02 role checks.`

**Security markers in US-01:** None required (no SEC flaws introduced yet). Do not add `[VULN]` / `[FIX]` comments until US-02 auth code lands.

---

## 5. Report seed files (`src/reports/`)

Create realistic plain-text lab excerpts (no PHI beyond fake names matching `setup.sql`).

| File | Lines (approx.) | Content cues |
| :--- | :--- | :--- |
| `lab_report_101.txt` | 15–25 | Patient: Alice Johnson; CBC values; ReportId 101 |
| `lab_report_102.txt` | 15–25 | Patient: Bob Smith; Lipid panel; confidentiality note |
| `lab_report_103.txt` | 15–25 | Patient: Dr. Claire Bennett; executive screening |

---

## 6. `src/README.md` content outline

1. **Prerequisites:** IIS ASP enabled, SQL Server Express, run `Docs/Scripts/setup.sql`
2. **IIS / IIS Express:** Physical path = repo `src/`; default documents include `portal_vulnerable.asp` / `portal_secure.asp`
3. **Connection:** Document `BuildConnectionString` constants; Windows auth vs SQL auth
4. **Test accounts** (from `setup.sql`):

   | Email | Password | Role | Hash style |
   | :--- | :--- | :--- | :--- |
   | `alice.johnson@medlegacy.local` | `Password123!` | Patient | MD5 (vulnerable flow) |
   | `bob.smith@medlegacy.local` | `Password123!` | Patient | MD5 |
   | `dr.claire@medlegacy.local` | `Password123!` | Admin | Salted SHA-256 |

5. **URLs:** `http://localhost:<port>/portal_vulnerable.asp`, `portal_secure.asp`
6. **Disclaimer:** Educational lab only

---

## 7. SQL used in US-01

**None** for production behavior. Optional developer-only smoke test (commented out in source):

```sql
-- SELECT COUNT(*) AS PatientCount FROM dbo.Patients;
```

---

## 8. Implementation order

1. Create `src/reports/*.txt` and `src/README.md`
2. Implement `portal_vulnerable.asp` server header + HTML/CSS
3. Copy to `portal_secure.asp`; change banner, title, form action, `pageModeBanner` string only
4. Visual diff the two files — CSS and layout must match except allowed deltas in Section 4
5. Manual check: line 1 `Option Explicit`; no `Request("` without collection name

---

## 9. Acceptance criteria traceability

| AC (US-01) | Plan section |
| :--- | :--- |
| Both `.asp` line 1 `Option Explicit` | §2, §3 |
| `src/reports/` + three lab files | §5 |
| `src/README.md` | §6 |
| OLEDB `MedLegacyDB` + cleanup | §3.1–3.2 |
| Identical CSS + mode banner | §4 |

---

## 10. Handoff to US-02

Files to extend (no renames):

- `src/portal_vulnerable.asp` — add `[VULN: SEC-01|08|09|10]` login/redirect/cookie logic per [PLAN-US-02.md](./PLAN-US-02.md)
- `src/portal_secure.asp` — add `[FIX: SEC-…]` counterparts and crypto helpers

Preserve the HTML/CSS from US-01; US-02 only toggles `hidden` classes, messages, and server-side branches.