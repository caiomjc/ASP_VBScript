# PLAN-US-02: Login, Role Control & Post-Login Redirect

**User Story:** US-02 (EPIC-01 Feature 1.2)  
**Scope:** Implement Module A authentication on top of [PLAN-US-01.md](./PLAN-US-01.md) shells in `src/portal_vulnerable.asp` and `src/portal_secure.asp`.  
**References:** `Docs/Reference/SDD-Classic-ASP-Security-Lab.md` (Section 1, 3.4 Module A), `Docs/Reference/Classic ASP main vulnerabilities.md` (SEC-01, 08, 09, 10), `Docs/Scripts/setup.sql`

---

## 1. Files to create or modify (`src/` only)

| Path | Action | Notes |
| :--- | :--- | :--- |
| `src/portal_vulnerable.asp` | **Modify** | Add vulnerable auth, cookies, redirects, error disclosure |
| `src/portal_secure.asp` | **Modify** | Add parameterized auth, session roles, safe redirect, SHA-256 verify |
| `src/README.md` | **Modify** (optional) | Add login testing notes, `returnUrl` abuse examples for lab |

**No new `.asp` files** in US-02 (single-page lab). **Do not** implement Modules B–F (profile, downloads, XML, SSRF).

---

## 2. VBScript guardrails (Section 1) — auth-specific rules

| Rule | US-02 requirement |
| :--- | :--- |
| 1 `Option Explicit` | New variables in login block: `Dim email, password, sql, rs, cmd, md5Hex, …` at start of scope |
| 2 `Set` / cleanup | Every `ADODB.Command` / `Recordset`: `Set rs = cmd.Execute`, close RS, `Set cmd = Nothing` in all paths |
| 3 Nested `If` | Login success: `If Not rs Is Nothing Then` → `If Not rs.EOF Then` → read fields |
| 4 Parentheses | `md5Hex = ComputeMd5Hex(password)`; `Response.Write Server.HTMLEncode(msg & "")` |
| 5 Null-safe | All HTML: `Server.HTMLEncode(rs("Email") & "")`, `Server.HTMLEncode(Request.Form("email") & "")` on repopulation |
| 6 Redirect + End | **Secure file only** for all redirects. **Vulnerable file:** intentionally omit `Response.End` only where EPIC marks SEC-04 for *later* modules; for **login success redirect** vulnerable still uses open redirect without validation — **after** `Response.Redirect returnUrl` add comment `' [VULN: SEC-04] Missing Response.End — intentional for lab comparison on post-login path` and omit `Response.End` on vulnerable success redirect only per Module A vulnerable spec (redirect without validation). For failed auth re-render, no redirect. |
| 7 Request collections | `Request.Form("email")`, `Request.Form("password")`, `Request.Form("returnUrl")`, `Request.QueryString("returnUrl")`, `Request.Cookies("UserRole")` |

Clarification on guardrail 6 vs SEC-04: SDD Section 1 requires `Response.End` after every redirect in **secure** code. **Vulnerable** login success path: `Response.Redirect` to untrusted `returnUrl` **without** `Response.End` to demonstrate continued execution risk. All **secure** redirects: `Response.Redirect` + `Response.End`.

---

## 3. Shared page flow (both files)

```text
Page_Load
  ├─ Read returnUrl (QueryString, else Form hidden field)
  ├─ If Session("PatientId") non-empty → treat as logged in (see Session keys below)
  ├─ If POST form_action = "login" → Run Login pipeline (vuln vs secure)
  └─ Render: show #auth-panel OR #dashboard-panel (+ #admin-panel if admin)
```

### Session keys (secure + vulnerable)

| Key | Set on login | Cleared on logout |
| :--- | :--- | :--- |
| `Session("PatientId")` | `rs("PatientId")` | `Empty` / abandon session |
| `Session("FullName")` | `rs("FullName") & ""` | cleared |
| `Session("Email")` | `rs("Email") & ""` | cleared |

**Secure only:**

| Key | Value |
| :--- | :--- |
| `Session("UserRole")` | `rs("Role") & ""` |

**Vulnerable:** role **not** trusted from Session for admin UI — use cookie per SEC-08.

### Logout (both)

QueryString trigger: `?action=logout`

- Vulnerable: clear Session keys; expire `UserRole` cookie; redirect to self
- Secure: `Session.Abandon`; redirect to self with `Response.End`

---

## 4. Vulnerable implementation (`portal_vulnerable.asp`)

### 4.1 Functions / subs to add

| Name | Type | `Dim` locals | Purpose |
| :--- | :--- | :--- | :--- |
| `ComputeMd5Hex` | `Function` | `Dim md5, enc` | Return 32-char lowercase MD5 of password. Implementation: `CAPICOM.HashedData` algorithm CAPICOM_HASH_ALGORITHM_MD5 (if available) **or** `MSXML2.DOMDocument` + .NET `System.Security.Cryptography.MD5CryptoServiceProvider` via `CreateObject("MSXML2.DOMDocument")` / `Scriptlet.TypeLib` — document chosen provider in comment. Lab must match stored hash `2c103f2c4ed1e59c0b4e2e01821770fa` for `Password123!`. |
| `RenderLoginError` | `Sub` | `Dim msg` | Write generic wrapper; for SEC-09 also dump `Err.Description` + SQL |

### 4.2 Login POST pipeline

**Input:**

```vbscript
email = Request.Form("email")
password = Request.Form("password")
returnUrl = Request.Form("returnUrl")
If returnUrl = "" Then
  returnUrl = Request.QueryString("returnUrl")
End If
```

**' [VULN: SEC-01]** — SQL built via concatenation:

```sql
SELECT PatientId, Email, PasswordHash, FullName, Role, MedicalNotes, SSNLast4
FROM dbo.Patients
WHERE Email = '<email>'
  AND PasswordHash = '<md5Hex>'
```

VBScript shape:

```vbscript
' [VULN: SEC-01] Dynamic SQL — do not parameterize
md5Hex = ComputeMd5Hex(password)
sql = "SELECT PatientId, Email, PasswordHash, FullName, Role, MedicalNotes, SSNLast4 " & _
      "FROM dbo.Patients WHERE Email = '" & email & "' AND PasswordHash = '" & md5Hex & "'"
Set conn = GetDbConnection()
On Error Resume Next
Set rs = conn.Execute(sql)
```

**' [VULN: SEC-09]** — On `Err.Number <> 0` or connection failure:

- `Response.Write "<pre>" & Server.HTMLEncode(Err.Description & "") & "</pre>"`
- `Response.Write "<pre>SQL: " & Server.HTMLEncode(sql & "") & "</pre>"`
- Do **not** use generic user message

**On success** (`Not rs.EOF`):

```vbscript
Session("PatientId") = rs("PatientId")
Session("Email") = rs("Email") & ""
Session("FullName") = rs("FullName") & ""

' [VULN: SEC-08] Role in client cookie — no HttpOnly/Secure flags
Response.Cookies("UserRole") = rs("Role") & ""

' [VULN: SEC-10] Open redirect — no validation
If returnUrl <> "" Then
  Response.Redirect returnUrl
  ' [VULN: SEC-04] Missing Response.End after redirect (lab intentional)
Else
  Response.Redirect "portal_vulnerable.asp?view=dashboard"
  ' [VULN: SEC-04] Missing Response.End
End If
```

**On failure:** set `loginMessage` with optional reflection of email (encode output); re-show login form.

### 4.3 Admin panel visibility

```vbscript
adminPanelVisible = False
If Request.Cookies("UserRole") <> "" Then
  If Request.Cookies("UserRole") = "Admin" Then
    adminPanelVisible = True
  End If
End If
```

Comment: `' [VULN: SEC-08] Trusting client-controlled UserRole cookie for authorization UI`

### 4.4 Dashboard when logged in

Use `Session("PatientId")` non-empty for `isLoggedIn`. Set `displayEmail = Session("Email")`, `userRoleDisplay = Request.Cookies("UserRole") & ""` (not Session).

### 4.5 HTML changes (minimal)

- Optional `div.login-error` for messages
- Toggle `hidden` on `#auth-panel` / `#dashboard-panel` / `#admin-panel` from `isLoggedIn` and `adminPanelVisible`
- Logout link: `portal_vulnerable.asp?action=logout`
- Add lab hint paragraph under login (vulnerable only): small text explaining MD5 + test users

---

## 5. Secure implementation (`portal_secure.asp`)

### 5.1 Functions / subs to add

| Name | Type | `Dim` locals | Purpose |
| :--- | :--- | :--- | :--- |
| `ComputeSha256Hex` | `Function` | `Dim …` | SHA-256 hash of input string, lowercase hex |
| `VerifySaltedPassword` | `Function` | `Dim stored, salt, expectedHash, pos` | Parse `storedHash` format `salt:hex`; compute `SHA256(salt & plainPassword)` compare to `hex` |
| `SafeLocalRedirect` | `Sub` | `Dim url` | **' [FIX: SEC-10]** validate and redirect |
| `SetSecureSessionCookieFlags` | `Sub` | — | **' [FIX: SEC-09]** Configure session cookie via `Response.AddHeader` / note: classic ASP session cookie flags often set in `web.config` under `<sessionState cookieSameSite="Lax" />` — document in README; in code set any app cookies with `Response.Cookies("x").HttpOnly = True`, `.Secure = True` |

**`VerifySaltedPassword` logic:**

```vbscript
' stored = rs("PasswordHash") & ""
' pos = InStr(stored, ":")
' salt = Left(stored, pos - 1)
' expectedHash = Mid(stored, pos + 1)
' computed = ComputeSha256Hex(salt & plainPassword)
' VerifySaltedPassword = (LCase(computed) = LCase(expectedHash))
```

For users still on MD5-only hash (Alice/Bob), secure login **fails** password verify unless upgraded — **expected lab behavior:** secure portal login succeeds for `dr.claire@medlegacy.local` with SHA-256 record; document that migrating legacy MD5 users requires password reset (out of scope) or dual-mode verify (optional **' [FIX: SEC-09]** comment-only branch rejecting MD5 for secure portal).

Recommended: **secure portal rejects MD5-stored accounts** with generic message: `"Invalid email or password."` — forces analysts to use admin account on secure build.

### 5.2 Login POST pipeline

**' [FIX: SEC-01]** — Parameterized lookup by email only:

```vbscript
Set cmd = Server.CreateObject("ADODB.Command")
Set cmd.ActiveConnection = conn
cmd.CommandType = 1  ' adCmdText
cmd.CommandText = "SELECT PatientId, Email, PasswordHash, FullName, Role " & _
                  "FROM dbo.Patients WHERE Email = ?"
cmd.Parameters.Append cmd.CreateParameter("@Email", 200, 1, 150, email)  ' adVarChar=200, adParamInput=1
Set rs = cmd.Execute()
```

**' [FIX: SEC-09]** — Error handling:

```vbscript
On Error Resume Next
' execute...
If Err.Number <> 0 Then
  ' Log server-side: Session or Application log placeholder — Do not expose Err.Description to client
  loginMessage = "Unable to sign in. Please try again later."
  ' cleanup objects
End If
On Error GoTo 0
```

**Password verify** (when `Not rs.EOF`):

```vbscript
If VerifySaltedPassword(rs("PasswordHash") & "", password) Then
  Session("PatientId") = rs("PatientId")
  Session("Email") = rs("Email") & ""
  Session("FullName") = rs("FullName") & ""
  Session("UserRole") = rs("Role") & ""
  ' [FIX: SEC-08] Role only in Session — do not set UserRole cookie for auth
Else
  loginMessage = "Invalid email or password."
End If
```

**' [FIX: SEC-10]** + **' [FIX: SEC-04]** — Redirect helper:

```vbscript
Sub SafeLocalRedirect(url)
  Dim target
  target = url
  If target = "" Then
    target = "portal_secure.asp?view=dashboard"
  Else
    If Left(target, 1) = "/" Then
      If Left(target, 2) <> "//" Then
        ' allowed
      Else
        target = "portal_secure.asp?view=dashboard"
      End If
    Else
      If LCase(Left(target, 4)) = "http" Then
        target = "portal_secure.asp?view=dashboard"
      Else
        target = "portal_secure.asp?view=dashboard"
      End If
    End If
  End If
  Response.Redirect target
  Response.End
End Sub
```

Call `SafeLocalRedirect returnUrl` after successful login.

### 5.3 Admin panel visibility

```vbscript
' [FIX: SEC-08] Server-side Session role only — ignore Request.Cookies("UserRole")
adminPanelVisible = False
If Session("UserRole") <> "" Then
  If Session("UserRole") = "Admin" Then
    adminPanelVisible = True
  End If
End If
```

### 5.4 Session cookie hardening notes (SEC-09)

In `src/README.md` add `web.config` snippet for IIS:

```xml
<system.web>
  <httpCookies httpOnlyCookies="true" requireSSL="true" />
  <customErrors mode="On" />
</system.web>
```

Mark in ASP: `' [FIX: SEC-09] Relies on httpOnly/requireSSL in web.config for ASPSESSIONID`

### 5.5 HTML (secure)

Same layout as vulnerable. Differences:

- Form `action="portal_secure.asp"`
- No SQL/error `<pre>` blocks
- Generic `loginMessage` in `.login-error` with `Server.HTMLEncode(loginMessage & "")`
- `userRoleDisplay = Session("UserRole") & ""`

---

## 6. SQL reference (US-02)

| Variant | Statement |
| :--- | :--- |
| Vulnerable | Dynamic `SELECT ... WHERE Email = '...' AND PasswordHash = '...'` (SEC-01) |
| Secure | `SELECT PatientId, Email, PasswordHash, FullName, Role FROM dbo.Patients WHERE Email = ?` |

No `INSERT`/`UPDATE` in US-02.

**Test data** (`Docs/Scripts/setup.sql`):

| PatientId | Email | PasswordHash note |
| :--- | :--- | :--- |
| 1 | `alice.johnson@medlegacy.local` | MD5 `2c103f2c…` |
| 2 | `bob.smith@medlegacy.local` | MD5 |
| 3 | `dr.claire@medlegacy.local` | `MedSalt2025:cb7556a297282230a8af574b1f1267673a82935ed9f955a98d1336411b00c79f` |

---

## 7. HTML/CSS (no visual drift from US-01)

US-02 must **not** change colors, layout, or class names from PLAN-US-01 except:

- Conditional visibility (`hidden` class)
- `login-error` message block (same markup in both files)
- Logout link in dashboard header: `Sign out`

Suggested dashboard header row:

```html
<div class="dashboard-header">
  <h2>Welcome, <%= Server.HTMLEncode(displayEmail & "") %></h2>
  <a href="portal_*.asp?action=logout">Sign out</a>
</div>
<p class="text-muted">Role: <%= Server.HTMLEncode(userRoleDisplay & "") %></p>
```

---

## 8. Inline marker checklist

### `portal_vulnerable.asp`

| Marker | Location |
| :--- | :--- |
| `[VULN: SEC-01]` | SQL string concat + `conn.Execute(sql)` |
| `[VULN: SEC-09]` | MD5 verify; `Err.Description` + full SQL output |
| `[VULN: SEC-08]` | `Response.Cookies("UserRole")`; admin `If Request.Cookies("UserRole")` |
| `[VULN: SEC-10]` | `Response.Redirect returnUrl` without validation |
| `[VULN: SEC-04]` | Missing `Response.End` after login redirect |

### `portal_secure.asp`

| Marker | Location |
| :--- | :--- |
| `[FIX: SEC-01]` | `ADODB.Command` + `CreateParameter("@Email", …)` |
| `[FIX: SEC-09]` | `VerifySaltedPassword` / SHA-256; generic errors; cookie flags doc |
| `[FIX: SEC-08]` | `Session("UserRole")` only; no role cookie |
| `[FIX: SEC-10]` | `SafeLocalRedirect` path rules |
| `[FIX: SEC-04]` | `Response.End` immediately after every `Response.Redirect` |

---

## 9. Manual test plan (post-implementation)

| # | Scenario | Vulnerable expected | Secure expected |
| :--- | :--- | :--- | :--- |
| 1 | Login Alice + `Password123!` | Success; MD5 match | Generic failure (MD5 not accepted) |
| 2 | Login Dr. Claire + `Password123!` | Success if MD5 path used — **note:** Claire hash is SHA-256 only; vulnerable SQL compares MD5(password) to DB → login **fails** on vulnerable unless analyst uses SQLi | Success |
| 3 | Claire login with SQLi in email field | Bypass possible (SEC-01) | Parameter binding blocks |
| 4 | Set cookie `UserRole=Admin` without login | Admin panel visible (SEC-08) | Admin panel hidden |
| 5 | `?returnUrl=https://evil.com` after login | Browser sent to evil (SEC-10) | Stays on local dashboard |
| 6 | Invalid DB / bad SQL | SQL shown (SEC-09) | Generic message |

**Lab note:** Vulnerable flow uses MD5(password) in SQL; only Alice/Bob rows match. Dr. Claire demonstrates secure-hash storage — use her account on **secure** build; use Alice/Bob on **vulnerable** build for auth demos.

---

## 10. Acceptance criteria traceability (US-02)

| AC | Section |
| :--- | :--- |
| Vulnerable SEC-01 concat SQL | §4.2 |
| Vulnerable SEC-09 MD5 + error leak | §4.1–4.2 |
| Vulnerable SEC-08 cookie role | §4.2–4.3 |
| Vulnerable SEC-10 open redirect | §4.2 |
| Secure SEC-01 Command params | §5.2 |
| Secure SEC-09 SHA-256 + safe errors + cookies | §5.1–5.4 |
| Secure SEC-08 session role | §5.2–5.3 |
| Secure SEC-10 validate `returnUrl` + End | §5.1, §5.2 |

---

## 11. Implementation order

1. Add crypto helpers to both files (MD5 vulnerable; SHA-256 + verify secure)
2. Implement vulnerable POST handler with all `[VULN]` markers
3. Implement secure POST handler with all `[FIX]` markers
4. Wire dashboard / admin visibility + logout
5. Update `src/README.md` with test matrix (§9) and `web.config` snippet
6. Re-run guardrail audit (Section 2): nested RS checks, no `Request("key")`