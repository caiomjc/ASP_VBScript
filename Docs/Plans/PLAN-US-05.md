# PLAN-US-05: Report Watermark / Diagnostics by Reference ID

**User Story:** US-05 (EPIC-03 Feature 3.1)  
**Scope:** Module D — legacy PDF watermark / diagnostics tool in `src/portal_*.asp` (extends EPIC-01/02 per [PLAN-US-02.md](./PLAN-US-02.md)–[PLAN-US-04.md](./PLAN-US-04.md)).  
**References:** `Docs/Reference/SDD-Classic-ASP-Security-Lab.md` (Section 1, 3.4 Module D), `Docs/Reference/Classic ASP main vulnerabilities.md` (SEC-06), `Docs/Backlog/EPIC-03-legacy-integrations.md`

---

## 1. Files to modify (`src/` only)

| Path | Action |
| :--- | :--- |
| `src/portal_vulnerable.asp` | Add diagnostics card + `[VULN: SEC-06]` shell handler |
| `src/portal_secure.asp` | Add identical card + `[FIX: SEC-06]` RegExp + FSO simulation |
| `src/README.md` | Optional: command-injection lab payloads (educational) |

**Optional secure artifact:** `src/reports/watermark_audit.log` created at runtime by FSO (not committed). Do not add new `.asp` includes.

---

## 2. Integration map (preserve EPIC-01 & EPIC-02)

### 2.1 Dispatcher (server block, before HTML)

Extend existing chain without reordering critical branches:

```text
1. [KEEP] action=logout
2. [KEEP] action=download → US-04 HandleLabDownload_* (Response.End)
3. [KEEP] POST form_action = login
4. [KEEP] US-03 profile guard + update_profile + load
5. [KEEP] US-04 LoadLabReportList_* when isLoggedIn
6. [NEW] If POST form_action = "watermark_report" Then
         Call HandleWatermark_*()
7. [KEEP] Render HTML
```

**`form_action` value:** `watermark_report` (unique; do not collide with `login`, `update_profile`).

### 2.2 UI placement

| Element | Location |
| :--- | :--- |
| `#diagnostics-panel` | New `<section class="card">` after `#reports-panel` (US-04) inside `<main class="container">` |
| Visibility | Remove `hidden` when `isLoggedIn` (same rule as profile/reports — EPIC: patient **or** operator may use tool) |
| `#admin-panel` | **Unchanged** — watermark is not admin-only in backlog |

Both portals use **identical** section titles, labels, and CSS classes; only handler logic and result message encoding differ.

---

## 3. VBScript guardrails (Section 1) — Module D

| # | Rule | US-05 enforcement |
| :--- | :--- | :--- |
| 1 | `Option Explicit` | `Dim shell`, `Dim fso`, `Dim re`, `Dim reportRef`, `Dim exitCode`, `Dim auditPath`, `Dim logTs`, `Dim watermarkMessage`, etc. |
| 2 | `Set` / cleanup | `Set shell = CreateObject("WScript.Shell")` → `Set shell = Nothing` in all paths; same for `fso`, `re`; use `Set re = New RegExp` (VBScript native, still `Set re = Nothing`) |
| 3 | Nested `If` | Validation: `If re.Test(reportRef) Then` body; error paths nested. **Never** `If Not shell Is Nothing And exitCode = 0`. |
| 4 | Parentheses | `exitCode = shell.Run(cmdLine, 0, True)`; `watermarkMessage = Server.HTMLEncode(watermarkMessage & "")` (secure display) |
| 5 | Null-safe | Secure result panel: `Server.HTMLEncode(watermarkMessage & "")`. Vulnerable may show raw command output in `<pre>` for lab visibility — mark as ancillary disclosure, not SEC-09 AC |
| 6 | Redirect + End | US-05 uses PRG pattern **optional**; prefer same-page message to avoid breaking vuln demo. No redirects required. If redirect after POST on secure, `Response.End` after redirect |
| 7 | Request collections | `Request.Form("reportRef")`, `Request.Form("form_action")` only |

---

## 4. Shared UI — `#diagnostics-panel`

### 4.1 HTML (both files — identical structure)

```html
<section id="diagnostics-panel" class="card<%= diagnosticsHiddenClass %>">
  <h3>Report watermark &amp; diagnostics</h3>
  <p class="text-muted">Enter a report reference code to queue watermarking for print/audit.</p>
  <form method="post" action="portal_*.asp" id="watermark-form">
    <input type="hidden" name="form_action" value="watermark_report" />
    <div class="form-row">
      <label for="reportRef">Report reference ID</label>
      <input type="text" id="reportRef" name="reportRef" maxlength="64"
             placeholder="e.g. LAB-101-A" value="<%= reportRefValue %>" />
    </div>
    <button type="submit" class="btn-primary">Run diagnostic / watermark</button>
  </form>
  <% If watermarkMessage <> "" Then %>
  <div class="watermark-result"><%= watermarkResultMarkup %></div>
  <% End If %>
</section>
```

| Variable | Purpose |
| :--- | :--- |
| `diagnosticsHiddenClass` | `" hidden"` when not logged in |
| `reportRefValue` | Repopulate after POST — **secure:** `Server.HTMLEncode(reportRef & "")` in `value=""`; **vulnerable:** raw `reportRef` in value (optional SEC-02 adjacency; not US-05 AC) |
| `watermarkResultMarkup` | Pre-built in handler — encoded on secure, raw on vuln |

### 4.2 CSS (append to shared `<style>` in both files)

```css
#diagnostics-panel .watermark-result { margin-top: .75rem; padding: .75rem; background: #f8f9fa; border-radius: 4px; font-family: Consolas, monospace; font-size: .9rem; }
#diagnostics-panel input#reportRef { width: 100%; max-width: 320px; }
```

---

## 5. Vulnerable implementation — `[VULN: SEC-06]`

### 5.1 Routine: `HandleWatermarkVulnerable`

```vbscript
Sub HandleWatermarkVulnerable()
  Dim shell, reportRef, cmdLine, exitCode
  reportRef = Request.Form("reportRef")
  reportRefValue = reportRef

  Set shell = Server.CreateObject("WScript.Shell")
  ' [VULN: SEC-06] User input concatenated into cmd.exe command line
  cmdLine = "cmd.exe /c echo Watermarking " & reportRef
  exitCode = shell.Run(cmdLine, 0, True)
  Set shell = Nothing

  watermarkMessage = "Shell completed with exit code: " & exitCode
  watermarkResultMarkup = "<pre>" & watermarkMessage & "</pre>"
End Sub
```

**Lab payloads** (document in README only):

- `LAB-101 & whoami`
- `LAB-101 | ver`
- `LAB-101 & powershell -c Get-Process`

### 5.2 COM object

| ProgID | Usage |
| :--- | :--- |
| `WScript.Shell` | `shell.Run(cmdLine, intWindowStyle, bWaitOnReturn)` — window style `0` (hidden), wait `True` |

**No** `Scripting.FileSystemObject` in vulnerable path.

---

## 6. Secure implementation — `[FIX: SEC-06]`

### 6.1 Routine: `ValidateReportRef` (RegExp)

```vbscript
Function ValidateReportRef(ref)
  Dim re
  ValidateReportRef = False
  Set re = New RegExp
  re.Pattern = "^[A-Za-z0-9\-]{1,20}$"
  re.IgnoreCase = False
  re.Global = False
  If re.Test(ref & "") Then
    ValidateReportRef = True
  End If
  Set re = Nothing
End Function
```

| Rule | Value |
| :--- | :--- |
| Pattern | `^[A-Za-z0-9\-]{1,20}$` (exact per EPIC / SDD) |
| Engine | VBScript `RegExp` — **not** short-circuit boolean with other checks; nest `If ValidateReportRef(reportRef) Then` |

### 6.2 Routine: `HandleWatermarkSecure`

```vbscript
Sub HandleWatermarkSecure()
  Dim reportRef, fso, auditPath, ts, stamp
  reportRef = Trim(Request.Form("reportRef") & "")
  reportRefValue = Server.HTMLEncode(reportRef & "")

  If ValidateReportRef(reportRef) Then
    Set fso = Server.CreateObject("Scripting.FileSystemObject")
  auditPath = fso.BuildPath(Server.MapPath("reports"), "watermark_audit.log")
    Set ts = fso.OpenTextFile(auditPath, 8, True)
  stamp = Now() & " | WATERMARK | ref=" & reportRef & " | user=" & Session("PatientId")
    ts.WriteLine stamp
    ts.Close
    Set ts = Nothing
    Set fso = Nothing
    ' [FIX: SEC-06] Native VBScript/FSO only — no cmd.exe
    watermarkMessage = "Watermark queued for reference: " & reportRef
  Else
    watermarkMessage = "Invalid report reference format."
  End If
  watermarkResultMarkup = Server.HTMLEncode(watermarkMessage & "")
End Sub
```

### 6.3 COM object

| ProgID | Usage |
| :--- | :--- |
| `Scripting.FileSystemObject` | `BuildPath`, `OpenTextFile(..., 8, True)` append log |

**Prohibited on secure:** `WScript.Shell`, `cmd.exe`, `WScript.Exec`.

---

## 7. Optional secure hardening (not AC)

- Reuse US-03 `ValidateCsrfToken` on `watermark_report` POST — recommended but not listed in EPIC-03 AC; if added, mark comment only (not a SEC-05 demo in this story).

---

## 8. Inline marker checklist

| File | Marker | Location |
| :--- | :--- | :--- |
| `portal_vulnerable.asp` | `[VULN: SEC-06]` | `WScript.Shell.Run` + `cmd.exe /c echo Watermarking ` & `reportRef` |
| `portal_secure.asp` | `[FIX: SEC-06]` | `ValidateReportRef` RegExp; FSO log write; no shell |

---

## 9. Manual test plan

| # | Input | Vulnerable | Secure |
| :--- | :--- | :--- | :--- |
| 1 | `LAB-101-A` | Echo succeeds | Log line appended |
| 2 | `x & whoami` | Command injection | Rejected by RegExp |
| 3 | `$(long string > 20 chars)` | May run partial shell | Rejected |

---

## 10. Acceptance criteria traceability

| US-05 AC | Section |
| :--- | :--- |
| Vuln SEC-06 shell concat | §5 |
| Fix SEC-06 RegExp + FSO, no cmd | §6 |

---

## 11. Implementation order

1. Add `watermark_report` branch to dispatcher (after US-04 list load).
2. Add script variables + `HandleWatermark*` subs.
3. Insert `#diagnostics-panel` HTML (both files).
4. Add CSS snippet.
5. Regression: login, profile, download unchanged.