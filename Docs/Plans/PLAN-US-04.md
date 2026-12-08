# PLAN-US-04: List and Download Lab Report Files

**User Story:** US-04 (EPIC-02 Feature 2.2)  
**Scope:** Module C — lab report listing and file delivery from `src/reports/` (extends [PLAN-US-02.md](./PLAN-US-02.md) and coexists with [PLAN-US-03.md](./PLAN-US-03.md)).  
**References:** `Docs/Reference/SDD-Classic-ASP-Security-Lab.md` (Section 1, 3.4 Module C), `Docs/Reference/Classic ASP main vulnerabilities.md` (SEC-03, 04), `Docs/Scripts/setup.sql`, `Docs/Backlog/EPIC-02-records-and-reports.md`

---

## 1. Files to modify (`src/` only)

| Path | Action | Constraint |
| :--- | :--- | :--- |
| `src/portal_vulnerable.asp` | **Modify** | Add download dispatcher, list + IDOR/traversal handlers |
| `src/portal_secure.asp` | **Modify** | Add secure list + safe file streaming |
| `src/README.md` | **Modify** (optional) | IDOR and path traversal lab steps |
| `src/reports/*.txt` | **No change** | Already created in US-01 (`lab_report_101.txt`–`103.txt`) |

**No new `.asp` files.** File bytes stay under `src/reports/`.

---

## 2. Integration map (preserve EPIC-01 & US-03)

### 2.1 Dispatcher priority (top of server block, before HTML)

Order matters — **download must short-circuit** before any HTML is written:

```text
1. [KEEP] action=logout
2. [NEW] If Request.QueryString("action") = "download" Then
         Call HandleLabDownload_*()   ' ends with Response.End on success/failure
3. [KEEP] POST form_action = login
4. [KEEP] RequireAuthenticatedPatient + profile POST/load (US-03)
5. [NEW] If isLoggedIn Then Call LoadLabReportList_*()
6. [KEEP] Render page
```

If US-03 `RequireAuthenticatedPatient` is shared, **download handler** must either:

- Call the same guard at the start of `HandleLabDownload_*`, or
- Rely on dispatcher only invoking download when session exists (still call guard in **secure** file for defense in depth).

### 2.2 HTML placement

Add `#reports-panel` section after `#profile-panel` (or after `#dashboard-panel` if US-03 not merged yet — same visibility: shown when `isLoggedIn`).

| Section | EPIC-02 owner |
| :--- | :--- |
| `#dashboard-panel` | US-02 |
| `#profile-panel` | US-03 |
| `#reports-panel` | **US-04** |

---

## 3. VBScript guardrails (Section 1) — Module C

| # | Rule | US-04 enforcement |
| :--- | :--- | :--- |
| 1 | `Option Explicit` | `Dim fso`, `Dim ts`, `Dim stream`, `Dim reportId`, `Dim fileName`, `Dim safeFile`, `Dim ext`, `Dim reportsPath`, `Dim rs`, `Dim cmd`, list row vars |
| 2 | `Set` / cleanup | `Set fso = Server.CreateObject("Scripting.FileSystemObject")` → `Set fso = Nothing`; close recordsets; ado cleanup |
| 3 | Nested `If` | File exists checks: `If fso.FileExists(fullPath) Then` nested inside prior validation; RS loops: nested EOF checks |
| 4 | Parentheses | `safeFile = fso.GetFileName(rawName)`; `ext = LCase(Right(safeFile, 4))` |
| 5 | Null-safe | List UI: `Server.HTMLEncode(rs("Title") & "")` in **both** builds for table text (encoding list is not an AC flaw; vulnerable AC is IDOR/link params). Download error messages in secure: encode if rendered in HTML fallback page |
| 6 | Redirect + End | Secure: failed auth on download → redirect portal + `End`. Successful file send → `Response.End` after body. Vulnerable: auth guard may mirror US-03 (missing End) if guarding list view — download can still stream once reached |
| 7 | Request collections | `Request.QueryString("action")`, `Request.QueryString("reportId")`, `Request.QueryString("file")` — **never** `Request("reportId")` |

---

## 4. Seed data reference (`LabReports`)

From `Docs/Scripts/setup.sql`:

| ReportId | PatientId | Title (abbrev) | FileName |
| :--- | :--- | :--- | :--- |
| 101 | 1 (Alice) | CBC - Alice Johnson | `lab_report_101.txt` |
| 102 | 2 (Bob) | Lipid Panel - Bob | `lab_report_102.txt` |
| 103 | 3 (Dr. Claire) | Executive screening | `lab_report_103.txt` |

---

## 5. Vulnerable implementation (`portal_vulnerable.asp`)

### 5.1 New functions / subs

| Name | Type | Key `Dim` | Purpose |
| :--- | :--- | :--- | :--- |
| `LoadLabReportListVulnerable` | `Sub` | `conn`, `rs`, `sql`, `reportIdFilter` | Populate in-memory list or inline render data |
| `HandleLabDownloadVulnerable` | `Sub` | `conn`, `rs`, `sql`, `fso`, `fullPath`, `reportId`, `fileParam` | Stream file to client |
| `WriteTextFileToResponse` | `Sub` | `fso`, `ts`, `content` | Shared: set `ContentType`, write body, `Response.End` |

### 5.2 `' [VULN: SEC-04]` — List / lookup without ownership

**Optional list query** (show all rows — amplifies IDOR demo):

```sql
SELECT ReportId, PatientId, Title, FileName, CreatedAt
FROM dbo.LabReports
ORDER BY CreatedAt DESC
```

Or filter only by attacker-controlled `reportId`:

```vbscript
reportId = Request.QueryString("reportId")
If reportId <> "" Then
  ' [VULN: SEC-04] No Session("PatientId") in WHERE clause
  sql = "SELECT ReportId, PatientId, Title, FileName FROM dbo.LabReports WHERE ReportId = " & reportId
Else
  sql = "SELECT ReportId, PatientId, Title, FileName FROM dbo.LabReports"
End If
Set rs = conn.Execute(sql)
```

Nested loop builds table rows.

### 5.3 `' [VULN: SEC-03]` — Download via user-controlled path

Trigger URL shape (intentionally over-permissive):

```text
portal_vulnerable.asp?action=download&reportId=101&file=lab_report_101.txt
```

**Traversal payload example:**

```text
portal_vulnerable.asp?action=download&reportId=101&file=../../Docs/Scripts/setup.sql
```

**Handler logic:**

```vbscript
Sub HandleLabDownloadVulnerable()
  Dim fso, fullPath, fileParam, reportId, conn, rs, sql
  fileParam = Request.QueryString("file")
  reportId = Request.QueryString("reportId")

  ' [VULN: SEC-04] Lookup by reportId only — not tied to Session("PatientId")
  If reportId <> "" Then
    sql = "SELECT Title, FileName FROM dbo.LabReports WHERE ReportId = " & reportId
    Set conn = GetDbConnection()
    Set rs = conn.Execute(sql)
    ' Optionally ignore DB FileName entirely — lab allows pure file= param
  End If

  ' [VULN: SEC-03] Attacker-controlled relative path under MapPath
  fullPath = Server.MapPath("reports/" & fileParam)

  Set fso = Server.CreateObject("Scripting.FileSystemObject")
  If fso.FileExists(fullPath) Then
  Call WriteTextFileToResponse(fso, fullPath)  ' see §5.4
  Else
    Response.Status = "404 Not Found"
    Response.Write "File not found."
    Response.End
  End If
  Set fso = Nothing
End Sub
```

Comment at `MapPath`: `' [VULN: SEC-03] No GetFileName(); allows ../ traversal out of reports/`

### 5.4 Streaming helper (`WriteTextFileToResponse`)

```vbscript
Sub WriteTextFileToResponse(fso, physicalPath)
  Dim ts, content
  Response.Clear
  Response.Buffer = True
  Response.ContentType = "text/plain"
  Response.AddHeader "Content-Disposition", "attachment; filename=""" & fso.GetFileName(physicalPath) & """"
  Set ts = fso.OpenTextFile(physicalPath, 1, False)
  content = ts.ReadAll
  ts.Close
  Set ts = Nothing
  Response.Write content
  Response.End
End Sub
```

Use `ReadAll` for small lab files only.

### 5.5 HTML — `#reports-panel` (vulnerable)

Table columns: Report ID, Title, PatientId (shown for lab clarity), Download link.

```html
<section id="reports-panel" class="card">
  <h3>Lab reports</h3>
  <table class="report-table">
    <thead><tr><th>ID</th><th>Title</th><th>Patient</th><th></th></tr></thead>
    <tbody>
      <!-- repeat per RS row -->
      <tr>
        <td><%= rs("ReportId") %></td>
        <td><%= Server.HTMLEncode(rs("Title") & "") %></td>
        <td><%= rs("PatientId") %></td>
        <td>
          <!-- [VULN: SEC-03] file query param exposed to tampering -->
          <a href="portal_vulnerable.asp?action=download&amp;reportId=<%= rs("ReportId") %>&amp;file=<%= rs("FileName") %>">
            Download
          </a>
        </td>
      </tr>
    </tbody>
  </table>
</section>
```

Optional note in UI (small print): “Try changing `reportId` or `file` in the URL.”

---

## 6. Secure implementation (`portal_secure.asp`)

### 6.1 New functions / subs

| Name | Type | Key `Dim` | Purpose |
| :--- | :--- | :--- | :--- |
| `LoadLabReportListSecure` | `Sub` | `conn`, `cmd`, `rs`, `pid` | Parameterized list for current patient |
| `HandleLabDownloadSecure` | `Sub` | `conn`, `cmd`, `rs`, `fso`, `pid`, `reportId` | DB-bound filename + sanitization |
| `IsAllowedReportExtension` | `Function` | `Dim ext` | Allow `.txt`, `.pdf` only |
| `WriteTextFileToResponse` | `Sub` | (same as vuln) | Reuse pattern; **only** after checks pass |

### 6.2 `' [FIX: SEC-04]` — List scoped to session

```vbscript
pid = CLng(Session("PatientId"))
Set cmd = Server.CreateObject("ADODB.Command")
Set cmd.ActiveConnection = conn
cmd.CommandType = 1
cmd.CommandText = "SELECT ReportId, Title, FileName, CreatedAt FROM dbo.LabReports WHERE PatientId = ? ORDER BY CreatedAt DESC"
cmd.Parameters.Append cmd.CreateParameter("@PatientId", 3, 1, , pid)
Set rs = cmd.Execute()
```

Download: require logged-in user (`RequireAuthenticatedPatient` from US-03).

### 6.3 `' [FIX: SEC-03]` — Filename from DB only

**Query** (no `file` query string used):

```vbscript
reportId = CLng(Request.QueryString("reportId"))  ' validate IsNumeric first; nested If

cmd.CommandText = "SELECT FileName, Title FROM dbo.LabReports WHERE ReportId = ? AND PatientId = ?"
cmd.Parameters.Append cmd.CreateParameter("@ReportId", 3, 1, , reportId)
cmd.Parameters.Append cmd.CreateParameter("@PatientId", 3, 1, , pid)
Set rs = cmd.Execute()
```

Nested RS check:

```vbscript
If Not rs Is Nothing Then
  If Not rs.EOF Then
    rawFileName = rs("FileName") & ""
    ' proceed
  Else
    ' 404 — no record for this user/report combo (IDOR blocked)
  End If
End If
```

**Sanitize & allowlist:**

```vbscript
Set fso = Server.CreateObject("Scripting.FileSystemObject")
safeFile = fso.GetFileName(rawFileName)   ' [FIX: SEC-03] strip any path segments
If IsAllowedReportExtension(safeFile) Then
  reportsPath = Server.MapPath("reports/")
  fullPath = fso.BuildPath(reportsPath, safeFile)
  If fso.FileExists(fullPath) Then
    ' Optional: ensure fullPath starts with reportsPath (canonical check)
    Call WriteTextFileToResponse(fso, fullPath)
  End If
End If
Set fso = Nothing
```

**`IsAllowedReportExtension`:**

```vbscript
Function IsAllowedReportExtension(fileName)
  Dim ext
  ext = LCase(fso.GetExtensionName(fileName))
  If ext = "txt" Then
    IsAllowedReportExtension = True
  Else
    If ext = "pdf" Then
      IsAllowedReportExtension = True
    Else
      IsAllowedReportExtension = False
    End If
  End If
End Function
```

Use nested `If` (not `Or` in one condition) if combining extension checks with other predicates.

**Secure download URL** (no `file` parameter):

```text
portal_secure.asp?action=download&reportId=101
```

### 6.4 HTML — `#reports-panel` (secure)

Same table layout as vulnerable for side-by-side comparison; link omits `file`:

```html
<a href="portal_secure.asp?action=download&amp;reportId=<%= rs("ReportId") %>">Download</a>
```

Encode titles: `<%= Server.HTMLEncode(rs("Title") & "") %>`. Do not expose other patients’ `PatientId` column (omit column or always current user).

### 6.5 CSS additions (both files, identical)

```css
.report-table { width: 100%; border-collapse: collapse; }
.report-table th, .report-table td { text-align: left; padding: .5rem; border-bottom: 1px solid #dde3ea; }
.report-table a { color: #0d6e6e; font-weight: 600; }
```

---

## 7. SQL summary

| Operation | Vulnerable | Secure |
| :--- | :--- | :--- |
| List reports | `SELECT ... FROM LabReports` [+ optional `WHERE ReportId = ?` **without** PatientId] | `WHERE PatientId = ?` |
| Download lookup | `WHERE ReportId = <QS>` only | `WHERE ReportId = ? AND PatientId = ?` |
| File path | `Server.MapPath("reports/" & Request.QueryString("file"))` | `BuildPath(MapPath("reports/"), fso.GetFileName(rs("FileName")))` |

---

## 8. FileSystemObject operations checklist

| Step | Vulnerable | Secure |
| :--- | :--- | :--- |
| Create FSO | `Scripting.FileSystemObject` | Same |
| Resolve path | `MapPath("reports/" & userFile)` | `GetFileName` then `BuildPath` |
| Extension check | None | `GetExtensionName` + allowlist |
| Open/read | `OpenTextFile(path, 1)` | Same, only after validation |
| Cleanup | `Set fso = Nothing` | Same |

---

## 9. Inline marker checklist

### `portal_vulnerable.asp`

| Marker | Location |
| :--- | :--- |
| `[VULN: SEC-04]` | `WHERE ReportId = ...` without `PatientId`; list shows all patients’ reports |
| `[VULN: SEC-03]` | `Server.MapPath("reports/" & Request.QueryString("file"))`; download link includes `file=` |

### `portal_secure.asp`

| Marker | Location |
| :--- | :--- |
| `[FIX: SEC-04]` | Parameterized `ReportId` + `PatientId`; list query scoped to session |
| `[FIX: SEC-03]` | Filename from RS only; `GetFileName`; extension allowlist; no `file` QS |

---

## 10. Manual test plan

| # | Scenario | Vulnerable | Secure |
| :--- | :--- | :--- | :--- |
| 1 | Alice login, download report 101 | Success | Success (`lab_report_101.txt`) |
| 2 | Alice requests `reportId=102` (Bob’s) | Bob’s report metadata/file accessible (IDOR) | Blocked / empty |
| 3 | `file=../../Docs/Scripts/setup.sql` | `setup.sql` contents returned | Ignored; only DB filename used |
| 4 | `file=lab_report_101.txt` with wrong `reportId` | May still leak file via path | Report must match session patient |
| 5 | Invalid extension in DB (hypothetical `.asp`) | May serve if path exists | `IsAllowedReportExtension` blocks |

**Paths:** Physical reports live at `src/reports/`; traversal target example `Docs/Scripts/setup.sql` is relative to site root when IIS points at repo root — document actual traversal depth in README based on IIS physical path. If site root is **only** `src/`, traversal may need `../Docs/Scripts/setup.sql` — note in README.

---

## 11. Interaction with US-03 auth guard

| Build | Profile guard (US-03) | Reports list |
| :--- | :--- | :--- |
| Vulnerable | Missing `End` after redirect | Call same `RequireAuthenticatedPatient` before list; user may still see reports if execution continues |
| Secure | Redirect + `End` | Only reachable when session valid |

Download handlers: **secure** always calls `RequireAuthenticatedPatient` at top; **vulnerable** should mirror for comparable UX but keep IDOR in SQL/path logic.

---

## 12. Acceptance criteria traceability

| US-04 AC | Plan section |
| :--- | :--- |
| Vuln SEC-04 reportId-only query | §5.2–5.3 |
| Vuln SEC-03 MapPath + `file` QS | §5.3, §5.5 |
| Fix SEC-04 Command + PatientId | §6.2–6.3 |
| Fix SEC-03 DB filename + GetFileName + ext | §6.3 |

---

## 13. Implementation order

1. Add `action=download` branch at top of both files (before HTML).
2. Implement `HandleLabDownloadVulnerable` / `HandleLabDownloadSecure` + `WriteTextFileToResponse`.
3. Implement list loaders; wire into logged-in page flow.
4. Add `#reports-panel` + table markup (identical structure).
5. Add `.report-table` CSS to both files.
6. Regression-test EPIC-01 login and US-03 profile forms.
7. Update `src/README.md` with §10 steps and IIS path note.