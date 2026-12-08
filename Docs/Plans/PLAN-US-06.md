# PLAN-US-06: Import and Parse Insurance Claim XML Payloads

**User Story:** US-06 (EPIC-03 Feature 3.2)  
**Scope:** Module E — XML insurance claim importer in `src/portal_*.asp`.  
**References:** SDD Section 1 & 3.4 Module E; vulnerabilities reference SEC-07 & SEC-02; prior plans US-01–US-04.

---

## 1. Files to modify (`src/` only)

| Path | Action |
| :--- | :--- |
| `src/portal_vulnerable.asp` | `[VULN: SEC-07]` MSXML2.DOMDocument + unsafe parser flags |
| `src/portal_secure.asp` | `[FIX: SEC-07]` DOMDocument.6.0 + hardening; `[FIX: SEC-02]` encoded output |

No new files required. Sample XXE payloads documented in `src/README.md` only (not deployed as files).

---

## 2. Integration map

### 2.1 Dispatcher

```text
… existing US-01..04 branches …
[NEW] If POST form_action = "import_claim_xml" Then Call HandleClaimImport_*()
```

**`form_action`:** `import_claim_xml`

### 2.2 UI — `#claims-panel`

| Property | Value |
| :--- | :--- |
| DOM id | `claims-panel` |
| Position | After `#diagnostics-panel` (US-05) or after `#reports-panel` if US-05 not landed yet |
| Visibility | `isLoggedIn` — remove `hidden` |

---

## 3. VBScript guardrails — Module E

| # | Rule | US-06 enforcement |
| :--- | :--- | :--- |
| 2 | `Set` / cleanup | `Set xmlDoc = …`, `Set claimIdNode = …` → `Set xmlDoc = Nothing` after parse |
| 3 | Nested `If` | After `loadXML`: `If xmlDoc.parseError.errorCode = 0 Then` → nested node checks: `If Not claimIdNode Is Nothing Then` → `If claimIdNode.text <> "" Then` |
| 5 | Null-safe encode | **Secure only:** `Server.HTMLEncode(claimId & "")` for display |
| 7 | Collections | `Request.Form("claim_xml")`, `Request.Form("form_action")` |

---

## 4. Shared UI — `#claims-panel`

```html
<section id="claims-panel" class="card<%= claimsHiddenClass %>">
  <h3>Insurance claim XML importer</h3>
  <p class="text-muted">Paste a claim XML fragment to extract Claim ID and diagnosis code.</p>
  <form method="post" action="portal_*.asp" id="claim-xml-form">
    <input type="hidden" name="form_action" value="import_claim_xml" />
    <div class="form-row">
      <label for="claim_xml">Claim XML</label>
      <textarea id="claim_xml" name="claim_xml" rows="10" class="claim-xml-input" placeholder="&lt;Claim&gt;...&lt;/Claim&gt;"><%= claimXmlValue %></textarea>
    </div>
    <button type="submit" class="btn-primary">Parse claim</button>
  </form>
  <% If claimParseAttempted Then %>
  <div class="claim-parse-result">
    <h4>Parsed fields</h4>
    <dl class="claim-dl">
      <dt>Claim ID</dt>
      <dd><%= claimIdDisplay %></dd>
      <dt>Diagnosis code</dt>
      <dd><%= diagnosisCodeDisplay %></dd>
    </dl>
    <% If claimErrorMessage <> "" Then %>
    <p class="claim-error"><%= claimErrorDisplay %></p>
    <% End If %>
  </div>
  <% End If %>
</section>
```

| Variable | Vulnerable | Secure |
| :--- | :--- | :--- |
| `claimXmlValue` | Raw repost of XML in textarea | `Server.HTMLEncode(claimXml & "")` |
| `claimIdDisplay` | Raw `claimId` — **SEC-07 demo** | `Server.HTMLEncode(claimId & "")` **' [FIX: SEC-02]** |
| `diagnosisCodeDisplay` | Raw | Encoded **' [FIX: SEC-02]** |
| `claimErrorDisplay` | Raw parse errors | Encoded |

### CSS (both files)

```css
textarea.claim-xml-input { width: 100%; font-family: Consolas, monospace; font-size: .85rem; }
.claim-dl dt { font-weight: 600; margin-top: .5rem; }
.claim-dl dd { margin-left: 0; }
.claim-error { color: #842029; }
```

---

## 5. Sample XML for lab (README / manual tests)

**Benign:**

```xml
<Claim>
  <ClaimId>CLM-2025-88421</ClaimId>
  <DiagnosisCode>E11.9</DiagnosisCode>
</Claim>
```

**XXE probe (vulnerable only — educational):**

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///c:/windows/win.ini">]>
<Claim>
  <ClaimId>&xxe;</ClaimId>
  <DiagnosisCode>TEST</DiagnosisCode>
</Claim>
```

Implementers must not ship automated XXE files; document in README.

---

## 6. Vulnerable — `[VULN: SEC-07]`

### 6.1 Routine: `HandleClaimImportVulnerable`

```vbscript
Sub HandleClaimImportVulnerable()
  Dim xmlDoc, xmlPayload, claimIdNode, diagNode
  claimParseAttempted = True
  xmlPayload = Request.Form("claim_xml")
  claimXmlValue = xmlPayload

  Set xmlDoc = Server.CreateObject("MSXML2.DOMDocument")
  ' [VULN: SEC-07] Legacy parser with external entities enabled
  xmlDoc.async = False
  xmlDoc.resolveExternals = True
  xmlDoc.validateOnParse = True

  xmlDoc.loadXML xmlPayload

  If xmlDoc.parseError.errorCode = 0 Then
    Set claimIdNode = xmlDoc.selectSingleNode("//ClaimId")
    If Not claimIdNode Is Nothing Then
      claimId = claimIdNode.text
    End If
    Set diagNode = xmlDoc.selectSingleNode("//DiagnosisCode")
    If Not diagNode Is Nothing Then
      diagnosisCode = diagNode.text
    End If
    Set claimIdNode = Nothing
    Set diagNode = Nothing
  Else
    claimErrorMessage = xmlDoc.parseError.reason
  End If
  Set xmlDoc = Nothing

  claimIdDisplay = claimId
  diagnosisCodeDisplay = diagnosisCode
  claimErrorDisplay = claimErrorMessage
End Sub
```

### 6.2 COM object

| ProgID | Settings |
| :--- | :--- |
| `MSXML2.DOMDocument` | `resolveExternals = True`, `validateOnParse = True` — **avoid** `MSXML2.DOMDocument.6.0` on vulnerable build |

XPath: `//ClaimId`, `//DiagnosisCode` (tolerates wrapped root).

**SEC-02 on vulnerable:** Intentionally **omit** `HTMLEncode` on `claimIdDisplay` / `diagnosisCodeDisplay` so extracted entity content renders/stores as HTML context allows (XXE exfil visible in DD cells).

---

## 7. Secure — `[FIX: SEC-07]` + `[FIX: SEC-02]`

### 7.1 Routine: `HandleClaimImportSecure`

```vbscript
Sub HandleClaimImportSecure()
  Dim xmlDoc, xmlPayload, claimIdNode, diagNode
  claimParseAttempted = True
  xmlPayload = Request.Form("claim_xml") & ""
  claimXmlValue = Server.HTMLEncode(xmlPayload)

  Set xmlDoc = Server.CreateObject("MSXML2.DOMDocument.6.0")
  ' [FIX: SEC-07] Hardened parser configuration
  xmlDoc.async = False
  xmlDoc.resolveExternals = False
  xmlDoc.validateOnParse = False
  xmlDoc.setProperty "ProhibitDTD", True

  xmlDoc.loadXML xmlPayload

  If xmlDoc.parseError.errorCode = 0 Then
    Set claimIdNode = xmlDoc.selectSingleNode("//ClaimId")
    If Not claimIdNode Is Nothing Then
      claimId = claimIdNode.text & ""
    End If
    Set diagNode = xmlDoc.selectSingleNode("//DiagnosisCode")
    If Not diagNode Is Nothing Then
      diagnosisCode = diagNode.text & ""
    End If
    Set claimIdNode = Nothing
    Set diagNode = Nothing
  Else
    claimErrorMessage = "Could not parse claim XML."
  End If
  Set xmlDoc = Nothing

  ' [FIX: SEC-02] Encode before HTML
  claimIdDisplay = Server.HTMLEncode(claimId & "")
  diagnosisCodeDisplay = Server.HTMLEncode(diagnosisCode & "")
  claimErrorDisplay = Server.HTMLEncode(claimErrorMessage & "")
End Sub
```

### 7.2 COM object comparison

| | Vulnerable | Secure |
| :--- | :--- | :--- |
| ProgID | `MSXML2.DOMDocument` | `MSXML2.DOMDocument.6.0` |
| DTD / externals | Enabled | `ProhibitDTD` = True, `resolveExternals` = False |

### 7.3 Page-level `Dim` additions

`claimXml`, `claimId`, `diagnosisCode`, `claimParseAttempted`, `claimErrorMessage`, `claimXmlValue`, `claimIdDisplay`, `diagnosisCodeDisplay`, `claimErrorDisplay`, `claimsHiddenClass`, plus `xmlDoc`, `claimIdNode`, `diagNode` in subs.

---

## 8. Inline marker checklist

| File | Markers |
| :--- | :--- |
| `portal_vulnerable.asp` | `[VULN: SEC-07]` on parser flags and ProgID |
| `portal_secure.asp` | `[FIX: SEC-07]` on .6.0 + properties; `[FIX: SEC-02]` on display assignments |

---

## 9. Manual test plan

| # | Test | Vulnerable | Secure |
| :--- | :--- | :--- | :--- |
| 1 | Benign XML | Fields populated | Fields populated, encoded |
| 2 | XXE `file://` win.ini | Entity content in Claim ID field | Parse error or empty entity |
| 3 | `<ClaimId><script>alert(1)</script></ClaimId>` | XSS in DD if unencoded | Script escaped |

---

## 10. Acceptance criteria traceability

| AC | Section |
| :--- | :--- |
| Vuln SEC-07 DOMDocument + flags | §6 |
| Fix SEC-07 .6.0 + ProhibitDTD | §7 |
| Fix SEC-02 encode extracted fields | §7.1 |

---

## 11. Implementation order

1. Dispatcher branch `import_claim_xml`.
2. Implement handlers + variables.
3. Add `#claims-panel` + CSS.
4. Verify COM cleanup and nested `If` on nodes.
5. Regression EPIC-01/02 flows.