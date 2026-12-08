# PLAN-US-07: Partner Clinic Endpoint Health Status

**User Story:** US-07 (EPIC-03 Feature 3.3)  
**Scope:** Module F — external clinic status checker via `MSXML2.ServerXMLHTTP` in `src/portal_*.asp`.  
**References:** SDD Section 1 & 3.4 Module F; SEC-10 (SSRF / allowlist); [PLAN-US-02.md](./PLAN-US-02.md) `SafeLocalRedirect` (open redirect — separate from SSRF).

---

## 1. Files to modify (`src/` only)

| Path | Action |
| :--- | :--- |
| `src/portal_vulnerable.asp` | `[VULN: SEC-10]` unconstrained `ServerXMLHTTP` GET |
| `src/portal_secure.asp` | `[FIX: SEC-10]` HTTPS allowlist before `open`/`send` |
| `src/README.md` | SSRF lab targets (`127.0.0.1`, metadata IP) — educational |

---

## 2. Integration map

### 2.1 Dispatcher

```text
… existing branches (logout, download, login, profile, watermark, claim) …
[NEW] If POST form_action = "check_clinic_status" Then Call HandleClinicStatus_*()
```

**`form_action`:** `check_clinic_status`

### 2.2 UI — `#clinic-status-panel`

| Property | Value |
| :--- | :--- |
| Position | After `#claims-panel` (US-06) at end of logged-in cards |
| Visibility | `isLoggedIn` |

---

## 3. VBScript guardrails — Module F

| # | Rule | US-06 / US-07 enforcement |
| :--- | :--- | :--- |
| 2 | `Set` / cleanup | `Set http = Server.CreateObject("MSXML2.ServerXMLHTTP")` → `Set http = Nothing` after response read |
| 3 | Nested `If` | Allowlist: loop URLs with nested match; **do not** `If isHttps And IsAllowlisted(url)` if second operand could call functions unsafe — use nested `If` per candidate |
| 5 | Null-safe | `clinicStatusDisplay = Server.HTMLEncode(statusText & "")` on secure; vuln may show raw response in `<pre>` (SSRF demo) |
| 7 | Collections | `Request.Form("clinicUrl")` — optional preset via `<select>` still posts full URL string |

---

## 4. Shared UI — `#clinic-status-panel`

```html
<section id="clinic-status-panel" class="card<%= clinicHiddenClass %>">
  <h3>Partner clinic status</h3>
  <p class="text-muted">Check health of an approved partner clinic endpoint.</p>
  <form method="post" action="portal_*.asp" id="clinic-status-form">
    <input type="hidden" name="form_action" value="check_clinic_status" />
    <div class="form-row">
      <label for="clinicUrl">Clinic health-check URL</label>
      <input type="url" id="clinicUrl" name="clinicUrl" class="clinic-url-input"
             placeholder="https://partner.example/health" value="<%= clinicUrlValue %>" />
    </div>
    <p class="text-muted small">Partner shortcuts (secure build): use allowlisted URLs only.</p>
    <button type="submit" class="btn-primary">Check status</button>
  </form>
  <% If clinicCheckAttempted Then %>
  <div class="clinic-status-result">
    <h4>Response</h4>
    <p><strong>Target:</strong> <%= clinicUrlResultDisplay %></p>
    <pre class="clinic-response-body"><%= clinicBodyDisplay %></pre>
    <% If clinicErrorMessage <> "" Then %>
    <p class="clinic-error"><%= clinicErrorDisplay %></p>
    <% End If %>
  </div>
  <% End If %>
</section>
```

**Secure `clinicUrlValue` / displays:** `Server.HTMLEncode(... & "")`.  
**Vulnerable:** raw URL and response body in markup for lab visibility (`[VULN: SEC-10]` SSRF exfil).

### CSS

```css
input.clinic-url-input { width: 100%; }
pre.clinic-response-body { max-height: 240px; overflow: auto; background: #f8f9fa; padding: .75rem; }
.clinic-error { color: #842029; }
```

---

## 5. Allowlist logic — secure only (`[FIX: SEC-10]`)

### 5.1 Constants (secure file — top of handler section)

Define **exact** approved partner URLs (HTTPS only). Example set for local lab:

```vbscript
Const CLINIC_ALLOW_1 = "https://partner-a.medlegacy.local/health"
Const CLINIC_ALLOW_2 = "https://partner-b.medlegacy.local/status"
Const CLINIC_ALLOW_3 = "https://httpbin.org/get"
```

Use fictional `.medlegacy.local` hosts for enterprise narrative; `httpbin.org` optional for reachable public smoke test (document in README).

### 5.2 Function: `IsAllowlistedClinicUrl`

```vbscript
Function IsAllowlistedClinicUrl(url)
  Dim u
  u = Trim(url & "")
  IsAllowlistedClinicUrl = False
  If u = CLINIC_ALLOW_1 Then
    IsAllowlistedClinicUrl = True
    Exit Function
  End If
  If u = CLINIC_ALLOW_2 Then
    IsAllowlistedClinicUrl = True
    Exit Function
  End If
  If u = CLINIC_ALLOW_3 Then
    IsAllowlistedClinicUrl = True
    Exit Function
  End If
End Function
```

**Rules (document in plan):**

- **Exact string match** after `Trim` — no prefix wildcards, no user-supplied host parsing.
- Reject `http://` (non-TLS), `127.0.0.1`, `169.254.169.254`, `localhost`, private IPs — by omission from allowlist.
- **Nested validation** before HTTP call:

```vbscript
If IsAllowlistedClinicUrl(clinicUrl) Then
  ' proceed with ServerXMLHTTP
Else
  clinicErrorMessage = "URL is not an approved partner clinic endpoint."
End If
```

### 5.3 Optional UI assist (secure)

`<datalist id="clinic-suggestions">` with same three URLs — user can still type; server allowlist is authoritative.

---

## 6. Vulnerable — `[VULN: SEC-10]` SSRF

### 6.1 Routine: `HandleClinicStatusVulnerable`

```vbscript
Sub HandleClinicStatusVulnerable()
  Dim http, clinicUrl
  clinicCheckAttempted = True
  clinicUrl = Request.Form("clinicUrl")
  clinicUrlValue = clinicUrl

  Set http = Server.CreateObject("MSXML2.ServerXMLHTTP")
  ' [VULN: SEC-10] No allowlist — arbitrary URL
  http.open "GET", clinicUrl, False
  http.send

  clinicStatusCode = http.status
  clinicBodyDisplay = http.responseText
  clinicUrlResultDisplay = clinicUrl
  Set http = Nothing
End Sub
```

### 6.2 COM object

| ProgID | Methods |
| :--- | :--- |
| `MSXML2.ServerXMLHTTP` | `.open "GET", clinicUrl, False` → `.send` → read `.status`, `.responseText` |

**Lab payloads** (README):

- `http://127.0.0.1/`
- `http://169.254.169.254/latest/meta-data/` (cloud metadata simulation)
- `http://localhost:80/`

---

## 7. Secure — `[FIX: SEC-10]`

### 7.1 Routine: `HandleClinicStatusSecure`

```vbscript
Sub HandleClinicStatusSecure()
  Dim http, clinicUrl, body
  clinicCheckAttempted = True
  clinicUrl = Trim(Request.Form("clinicUrl") & "")
  clinicUrlValue = Server.HTMLEncode(clinicUrl)

  If IsAllowlistedClinicUrl(clinicUrl) Then
    Set http = Server.CreateObject("MSXML2.ServerXMLHTTP")
    http.open "GET", clinicUrl, False
    http.setTimeouts 5000, 5000, 10000, 10000
    http.send
    body = http.responseText & ""
    clinicBodyDisplay = Server.HTMLEncode(body)
    clinicUrlResultDisplay = Server.HTMLEncode(clinicUrl)
    clinicStatusCode = http.status
    Set http = Nothing
  Else
    clinicErrorMessage = "URL is not an approved partner clinic endpoint."
    clinicErrorDisplay = Server.HTMLEncode(clinicErrorMessage & "")
  End If
End Sub
```

`setTimeouts` optional hardening (not AC) — reduces slowloris against allowlisted hosts.

### 7.2 RegExp

**Not used** for URL validation on secure build — **explicit allowlist only** per EPIC (contrast with US-05 `RegExp` for `reportRef`).

If implementers add defense-in-depth RegExp for `^https://`, it must not replace allowlist; nested after allowlist pass optional.

---

## 8. Relationship to EPIC-01 `SafeLocalRedirect`

| Concern | Mechanism | Story |
| :--- | :--- | :--- |
| Open redirect (`returnUrl`) | `Left(url,1)="/"` checks | US-02 SEC-10 |
| SSRF outbound HTTP | Clinic URL allowlist | **US-07 SEC-10** |

Do not reuse `SafeLocalRedirect` for clinic URLs — different threat model.

---

## 9. Full dispatcher order (all EPICs — continuity)

```text
1. action=logout
2. action=download (US-04)
3. POST login (US-02)
4. RequireAuthenticatedPatient + POST update_profile + LoadProfile (US-03)
5. LoadLabReportList (US-04)
6. POST watermark_report (US-05)
7. POST import_claim_xml (US-06)
8. POST check_clinic_status (US-07)
9. Render HTML: auth | dashboard | admin | profile | reports | diagnostics | claims | clinic-status
```

All new POST handlers should call `RequireAuthenticatedPatient` on **secure** portal; **vulnerable** mirrors US-03 guard (missing `End`) for consistency.

---

## 10. Page-level variables (US-07)

`clinicUrl`, `clinicUrlValue`, `clinicCheckAttempted`, `clinicBodyDisplay`, `clinicUrlResultDisplay`, `clinicErrorMessage`, `clinicErrorDisplay`, `clinicStatusCode`, `clinicHiddenClass`, `http` (local to sub).

---

## 11. Inline marker checklist

| File | Marker | Location |
| :--- | :--- | :--- |
| `portal_vulnerable.asp` | `[VULN: SEC-10]` | `ServerXMLHTTP.open "GET", clinicUrl` with raw Form value |
| `portal_secure.asp` | `[FIX: SEC-10]` | `IsAllowlistedClinicUrl` gate before `open` |

---

## 12. Manual test plan

| # | URL | Vulnerable | Secure |
| :--- | :--- | :--- | :--- |
| 1 | Allowlisted `https://httpbin.org/get` | 200 + body | 200 + encoded body |
| 2 | `http://127.0.0.1/` | Internal response leaked | Blocked |
| 3 | `https://evil.com/health` | Fetches evil | Blocked |

---

## 13. Acceptance criteria traceability

| US-07 AC | Section |
| :--- | :--- |
| Vuln SEC-10 direct ServerXMLHTTP | §6 |
| Fix SEC-10 allowlist | §5, §7 |

---

## 14. Implementation order

1. Add allowlist constants + `IsAllowlistedClinicUrl` (secure only).
2. Add `HandleClinicStatus*` + dispatcher branch.
3. Insert `#clinic-status-panel` + CSS (both files).
4. COM cleanup audit (`Set http = Nothing`).
5. Full regression across US-01–US-06 handlers.
6. README SSRF notes.