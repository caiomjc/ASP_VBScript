# PLAN-US-03: View and Update Patient Profile & Medical Notes

**User Story:** US-03 (EPIC-02 Feature 2.1)  
**Scope:** Module B — profile viewer/editor inside existing `src/portal_*.asp` (extends [PLAN-US-02.md](./PLAN-US-02.md)). **Does not** implement lab downloads ([PLAN-US-04.md](./PLAN-US-04.md)) or EPIC-03 modules.  
**References:** `Docs/Reference/SDD-Classic-ASP-Security-Lab.md` (Section 1, 3.4 Module B), `Docs/Reference/Classic ASP main vulnerabilities.md` (SEC-02, 04, 05), `Docs/Scripts/setup.sql`, `Docs/Backlog/EPIC-02-records-and-reports.md`

---

## 1. Files to modify (`src/` only)

| Path | Action | Constraint |
| :--- | :--- | :--- |
| `src/portal_vulnerable.asp` | **Modify** | Preserve EPIC-01 login/logout/redirect/admin code; add profile handlers + UI |
| `src/portal_secure.asp` | **Modify** | Same HTML/CSS chrome; secure profile + CSRF |
| `src/README.md` | **Modify** (optional) | US-03 test scenarios (XSS, CSRF) |

**No new files** under `src/` for US-03.

---

## 2. Integration map (do not break EPIC-01)

### 2.1 Where code lives in each `.asp` file

| Region | EPIC-01 (keep) | US-03 additions |
| :--- | :--- | :--- |
| **Server constants / DB helpers** | `BuildConnectionString`, `GetDbConnection`, `CloseDbConnection` | No changes |
| **Crypto / auth helpers** | `ComputeMd5Hex`, `VerifySaltedPassword`, `SafeLocalRedirect`, etc. | No changes to signatures |
| **Top-of-page dispatcher** (before HTML) | `action=logout`; `POST form_action=login` | Add `POST form_action=update_profile`; add `Call RequireAuthenticatedPatient()` before profile load/update |
| **Profile logic block** | — | New subs/functions (§4–§5) |
| **HTML `<main>`** | `#auth-panel`, `#dashboard-panel`, `#admin-panel` | Add `#profile-panel` **inside** logged-in view (sibling under `main`, shown when `isLoggedIn`) |
| **CSS `<style>`** | US-01 tokens | Add `.profile-notes`, `.status-banner`, `textarea.medical-notes` (same rules in both files) |

### 2.2 Extended page flow (both portals)

```text
Page_Load (server, before <!DOCTYPE>)
  ├─ [KEEP] If Request.QueryString("action") = "logout" → logout + redirect
  ├─ [SKIP US-03] If action = "download" → handled in US-04 (delegate only)
  ├─ [KEEP] If POST form_action = "login" → Module A login pipeline
  ├─ [NEW] If isLoggedIn Then
  │     ├─ [NEW] If POST form_action = "update_profile" → HandleProfileUpdate_*()
  │     └─ [NEW] LoadProfileForSession → fills profile* variables
  └─ [KEEP] Compute isLoggedIn, adminPanelVisible, dashboard visibility
Render HTML
  ├─ auth-panel (unchanged when not logged in)
  ├─ dashboard-panel (KEEP welcome + logout)
  ├─ profile-panel (NEW)
  └─ admin-panel (unchanged)
```

**Rule:** Login `form_action` values remain distinct: `login` vs `update_profile`. Never merge handlers.

---

## 3. VBScript guardrails (Section 1) — Module B

| # | Rule | US-03 enforcement |
| :--- | :--- | :--- |
| 1 | `Option Explicit` | New `Dim` in profile block: `profileEmail`, `profileFullName`, `profileMedicalNotes`, `profileSSNLast4`, `profileUpdateMessage`, `csrfToken`, `formCsrf`, `cmd`, `rs`, `patientId`, `newEmail`, `newNotes`, etc. |
| 2 | `Set` / cleanup | Profile `ADODB.Command` + recordset: close RS, `Set cmd = Nothing`, `Call CloseDbConnection(conn)` on all branches |
| 3 | Nested `If` | Loading RS: `If Not rs Is Nothing Then` → `If Not rs.EOF Then` → assign fields. **Never** `If Not rs Is Nothing And Not rs.EOF`. |
| 4 | Parentheses | `profileEmail = Server.HTMLEncode(profileEmail & "")` in secure templates; `Call RequireAuthenticatedPatient()` |
| 5 | Null-safe encode | **Secure:** every `<%= %>` for profile fields uses `Server.HTMLEncode(field & "")`. **Vulnerable:** intentional raw output per SEC-02 (§4.4). |
| 6 | Redirect + End | **Secure:** `RequireAuthenticatedPatient` → `Redirect` + `Response.End`. **Vulnerable:** redirect **without** `End` per SEC-04 (§4.2). EPIC-01 login redirect behavior unchanged. |
| 7 | Request collections | `Request.Form("email")`, `Request.Form("medical_notes")`, `Request.Form("csrf_token")`, `Request.Form("form_action")`, `Request.QueryString("msg")` only |

---

## 4. Vulnerable implementation (`portal_vulnerable.asp`)

### 4.1 New functions / subs

| Name | Type | Key `Dim` | Purpose |
| :--- | :--- | :--- | :--- |
| `RequireAuthenticatedPatient` | `Sub` | `Dim pid` | Auth gate for profile load/update |
| `LoadProfileVulnerable` | `Sub` | `Dim conn, rs, sql, pid` | Load patient row into script variables |
| `HandleProfileUpdateVulnerable` | `Sub` | `Dim conn, sql, pid, newEmail, newNotes` | Process POST update (no CSRF) |

### 4.2 `' [VULN: SEC-04]` — Authentication guard

Called at start of `LoadProfileVulnerable` and `HandleProfileUpdateVulnerable` (and before rendering `#profile-panel` data):

```vbscript
Sub RequireAuthenticatedPatient()
  Dim pid
  pid = Session("PatientId") & ""
  If pid = "" Then
    Response.Redirect "portal_vulnerable.asp"
    ' [VULN: SEC-04] Intentionally missing Response.End — execution may continue
  End If
End Sub
```

**Lab note:** Because `End` is missing, implementers may still set `isLoggedIn` from Session elsewhere; document that unauthenticated users might see profile markup if execution falls through — reinforce by calling guard without branching `Exit Sub` (do not add dead code that blocks the demo).

### 4.3 SQL — `Patients` table

**Load** (scoped to session; not an IDOR demo in US-03):

```sql
SELECT Email, FullName, MedicalNotes, SSNLast4
FROM dbo.Patients
WHERE PatientId = <Session("PatientId")>
```

VBScript (concatenate numeric `CLng(Session("PatientId"))` after validation, or concat string — not a required SEC-01 demo in this story):

```vbscript
pid = Session("PatientId")
sql = "SELECT Email, FullName, MedicalNotes, SSNLast4 FROM dbo.Patients WHERE PatientId = " & pid
Set conn = GetDbConnection()
Set rs = conn.Execute(sql)
```

Nested RS read into:

- `profileEmail`, `profileFullName`, `profileMedicalNotes`, `profileSSNLast4`

**Update** (no CSRF — §4.5):

```sql
UPDATE dbo.Patients
SET Email = '<newEmail>', MedicalNotes = N'<newNotes>'
WHERE PatientId = <pid>
```

Use dynamic concatenation from `Request.Form` (acceptable for lab; mark comment if desired as ancillary injection surface):

```vbscript
newEmail = Request.Form("email")
newNotes = Request.Form("medical_notes")
sql = "UPDATE dbo.Patients SET Email = '" & Replace(newEmail, "'", "''") & "', " & _
      "MedicalNotes = N'" & Replace(newNotes, "'", "''") & "' WHERE PatientId = " & pid
conn.Execute sql
```

After success: `Response.Redirect "portal_vulnerable.asp?msg=Profile+updated"` — may omit `Response.End` on this redirect too (optional second SEC-04 example); if used, add `' [VULN: SEC-04]` comment.

### 4.4 `' [VULN: SEC-02]` — HTML output (raw)

| Output location | Vulnerable markup |
| :--- | :--- |
| Full name (read-only display) | `<%= profileFullName %>` **without** `HTMLEncode` |
| Medical notes (read-only block) | `<div class="profile-notes"><%= profileMedicalNotes %></div>` |
| Flash / status | `<%= Request.QueryString("msg") %>` in `.status-banner` |
| Email input `value` | `value="<%= profileEmail %>"` (stored XSS via DB — Alice seed script) |
| Medical notes `<textarea>` body | `<%= profileMedicalNotes %>` between tags |

Alice’s seeded `MedicalNotes` includes `<script>alert(...)</script>` — must render executable in vulnerable build.

### 4.5 `' [VULN: SEC-05]` — Profile POST form (no CSRF)

```html
<form method="post" action="portal_vulnerable.asp" id="profile-form">
  <input type="hidden" name="form_action" value="update_profile" />
  <!-- [VULN: SEC-05] No csrf_token field -->
  <div class="form-row">
    <label for="profile-email">Email</label>
    <input type="email" id="profile-email" name="email" value="<%= profileEmail %>" required />
  </div>
  <div class="form-row">
    <label for="medical_notes">Medical notes</label>
    <textarea id="medical_notes" name="medical_notes" class="medical-notes" rows="8"><%= profileMedicalNotes %></textarea>
  </div>
  <div class="form-row">
    <label>SSN (last 4)</label>
    <span class="readonly-field"><%= profileSSNLast4 %></span>
  </div>
  <button type="submit" class="btn-primary">Save profile</button>
</form>
```

**Handler:** `HandleProfileUpdateVulnerable` runs on POST with **no** token check.

---

## 5. Secure implementation (`portal_secure.asp`)

### 5.1 New functions / subs

| Name | Type | Key `Dim` | Purpose |
| :--- | :--- | :--- | :--- |
| `RequireAuthenticatedPatient` | `Sub` | `Dim pid` | Redirect + **End** if no session |
| `EnsureCsrfToken` | `Sub` | `Dim i, token` | Initialize `Session("CsrfToken")` once per session |
| `ValidateCsrfToken` | `Function` → `Boolean` | `Dim posted` | Compare `Request.Form("csrf_token")` to session |
| `LoadProfileSecure` | `Sub` | `Dim conn, cmd, rs, pid` | Parameterized SELECT |
| `HandleProfileUpdateSecure` | `Sub` | `Dim conn, cmd, pid` | CSRF check + parameterized UPDATE |

### 5.2 `' [FIX: SEC-04]` — Authentication guard

```vbscript
Sub RequireAuthenticatedPatient()
  Dim pid
  pid = Session("PatientId") & ""
  If pid = "" Then
    Response.Redirect "portal_secure.asp"
    Response.End
  End If
End Sub
```

All profile SQL **must** bind `PatientId` from `Session("PatientId")` (never from user-supplied ID).

### 5.3 SQL — parameterized `Patients`

**Load:**

```vbscript
cmd.CommandType = 1
cmd.CommandText = "SELECT Email, FullName, MedicalNotes, SSNLast4 FROM dbo.Patients WHERE PatientId = ?"
cmd.Parameters.Append cmd.CreateParameter("@PatientId", 3, 1, , CLng(Session("PatientId")))  ' adInteger=3
Set rs = cmd.Execute()
```

**Update** (after CSRF pass):

```vbscript
cmd.CommandText = "UPDATE dbo.Patients SET Email = ?, MedicalNotes = ? WHERE PatientId = ?"
cmd.Parameters.Append cmd.CreateParameter("@Email", 200, 1, 150, newEmail)
cmd.Parameters.Append cmd.CreateParameter("@MedicalNotes", 202, 1, -1, newNotes)  ' adLongVarWChar=202 or adVarChar per provider
cmd.Parameters.Append cmd.CreateParameter("@PatientId", 3, 1, , CLng(Session("PatientId")))
cmd.Execute
```

On success: `Response.Redirect "portal_secure.asp?msg=Profile+updated"` then `Response.End`.

### 5.4 `' [FIX: SEC-05]` — CSRF

**Token generation** (on first logged-in hit / before render):

```vbscript
Sub EnsureCsrfToken()
  Dim token
  token = Session("CsrfToken") & ""
  If token = "" Then
    Session("CsrfToken") = GenerateCsrfToken()  ' 32+ char hex from Randomize/Rnd loop or CAPICOM
  End If
End Sub
```

`GenerateCsrfToken` as `Function` with `Dim` loop building hex string.

**Form:**

```html
<form method="post" action="portal_secure.asp" id="profile-form">
  <input type="hidden" name="form_action" value="update_profile" />
  <input type="hidden" name="csrf_token" value="<%= Server.HTMLEncode(Session("CsrfToken") & "") %>" />
  ...
</form>
```

**Handler:**

```vbscript
' [FIX: SEC-05]
If ValidateCsrfToken() = False Then
  profileUpdateMessage = "Invalid or expired form submission."
  Exit Sub
End If
```

### 5.5 `' [FIX: SEC-02]` — Encoded output

| Field | Markup |
| :--- | :--- |
| Full name | `<%= Server.HTMLEncode(profileFullName & "") %>` |
| Medical notes (display) | `<div class="profile-notes"><%= Server.HTMLEncode(profileMedicalNotes & "") %></div>` |
| QueryString msg | `<%= Server.HTMLEncode(Request.QueryString("msg") & "") %>` |
| Email `value` | `value="<%= Server.HTMLEncode(profileEmail & "") %>"` |
| Textarea body | `<%= Server.HTMLEncode(profileMedicalNotes & "") %>` |
| SSN last 4 | `<%= Server.HTMLEncode(profileSSNLast4 & "") %>` |

---

## 6. Shared HTML — `#profile-panel` section

Place **after** `#dashboard-panel`, same visibility rule: remove `hidden` when `isLoggedIn`.

```html
<section id="profile-panel" class="card<%= IIf(profileHidden, " hidden", "") %>">
  <h3>My profile &amp; medical notes</h3>
  <% ' status banners — encoded only in secure %>
  <!-- form per §4.5 or §5.5 -->
</section>
```

Use identical section headings and class names in both files. Vulnerable vs secure differs only in encoding, CSRF hidden field, and form `action` URL.

**Optional CSS additions** (both files, identical):

```css
.profile-notes { border: 1px solid #dde3ea; padding: .75rem; background: #fafbfc; margin-bottom: 1rem; }
textarea.medical-notes { width: 100%; font-family: inherit; }
.readonly-field { font-weight: 600; }
.status-banner { padding: .5rem .75rem; border-radius: 4px; background: #e8f4f4; margin-bottom: .75rem; }
```

---

## 7. Script variables reference (both files)

| Variable | Set by | Used in HTML |
| :--- | :--- | :--- |
| `profileEmail` | Load profile | Email input |
| `profileFullName` | Load profile | Display heading |
| `profileMedicalNotes` | Load profile | Textarea / notes div |
| `profileSSNLast4` | Load profile | Read-only label |
| `profileUpdateMessage` | Failed CSRF / errors (secure) | Banner |
| `profileHidden` | `Not isLoggedIn` | CSS `hidden` class |

---

## 8. Inline marker checklist

### `portal_vulnerable.asp`

| Marker | Location |
| :--- | :--- |
| `[VULN: SEC-04]` | `RequireAuthenticatedPatient` — no `Response.End` after redirect |
| `[VULN: SEC-02]` | Raw `<%= profileFullName %>`, `profileMedicalNotes`, `Request.QueryString("msg")`, unencoded attributes |
| `[VULN: SEC-05]` | Profile POST handler + form without `csrf_token` |

### `portal_secure.asp`

| Marker | Location |
| :--- | :--- |
| `[FIX: SEC-04]` | Guard with `Response.End`; UPDATE/SELECT scoped to `Session("PatientId")` |
| `[FIX: SEC-02]` | All dynamic profile outputs use `Server.HTMLEncode(... & "")` |
| `[FIX: SEC-05]` | `EnsureCsrfToken`, hidden input, `ValidateCsrfToken` in handler |

---

## 9. Manual test plan

| # | Test | Vulnerable | Secure |
| :--- | :--- | :--- | :--- |
| 1 | Login as Alice, open profile | Stored XSS in notes executes | Script shown as text |
| 2 | `?msg=<script>alert(1)</script>` | XSS fires | Encoded text |
| 3 | CSRF POST from external HTML | Update succeeds | Rejected |
| 4 | Access profile logged out | Redirect issued; page may still leak partial content (SEC-04) | Redirect + blank |

**Seed:** `setup.sql` PatientId 1 — Alice `MedicalNotes` XSS payload.

---

## 10. Acceptance criteria traceability

| US-03 AC | Plan section |
| :--- | :--- |
| Vuln SEC-04 guard without End | §4.2 |
| Vuln SEC-02 raw output | §4.4 |
| Vuln SEC-05 no CSRF | §4.5 |
| Fix SEC-04 guard + scoped SQL | §5.2–5.3 |
| Fix SEC-02 encode | §5.5 |
| Fix SEC-05 CSRF | §5.4 |

---

## 11. Implementation order

1. Add `RequireAuthenticatedPatient` to both files (vuln vs secure behavior).
2. Add load/update subs and wire dispatcher `form_action=update_profile`.
3. Insert `#profile-panel` HTML in both files (identical structure).
4. Add CSS snippets to both `<style>` blocks.
5. Verify EPIC-01 login/logout still works; run guardrail audit (§3).
6. Update `src/README.md` with §9 scenarios.