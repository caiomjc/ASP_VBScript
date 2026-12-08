# EPIC-03: Diagnostic Tools & Legacy External Integrations

**Goal:** Implement administrative utilities and external integration modules inside `src/` (PDF watermarking, XML insurance claim importer, and external clinic health-check), covering Command Injection, XXE, and SSRF.
**Target Solution Folder:** `src/`
**Technical References:** `@Docs/Reference/sdd-medlegacy-lab.md` (Sections 1 and 3.4 Modules D, E & F) and `@Docs/Reference/vulnerabilities-reference.md`.

---

## Feature 3.1: Report Diagnostics & Watermarking Tool

### US-05: Execute Report Watermark / Diagnostics by Reference ID
**As a** portal operator or patient,
**I want** to trigger a watermark/diagnostic task for a report reference code (`reportRef`),
**So that** the document is prepared for printing or audit tracking.

#### Acceptance Criteria — Vulnerable Version (`src/portal_vulnerable.asp`):
- [ ] **[VULN: SEC-06]** Concatenate `Request.Form("reportRef")` directly into a `WScript.Shell` call (`shell.Run("cmd.exe /c echo Watermarking " & reportRef)`), allowing OS Command Injection via `&` or `|`.

#### Acceptance Criteria — Secure Version (`src/portal_secure.asp`):
- [ ] **[FIX: SEC-06]** Validate `reportRef` against a strict regular expression (`^[A-Za-z0-9\-]{1,20}$`) and perform the logging/watermark simulation natively in VBScript (via `Scripting.FileSystemObject`), eliminating any `cmd.exe` shell execution.

---

## Feature 3.2: XML Insurance Claim Importer

### US-06: Import and Parse Insurance Claim XML Payloads
**As a** patient or billing clerk,
**I want** to paste XML claim data and extract `<ClaimId>` and `<DiagnosisCode>` fields,
**So that** I can validate claim details prior to submission.

#### Acceptance Criteria — Vulnerable Version (`src/portal_vulnerable.asp`):
- [ ] **[VULN: SEC-07]** Parse pasted XML using `Server.CreateObject("MSXML2.DOMDocument")` with `resolveExternals = True` and `validateOnParse = True`, exposing the parser to XXE attacks.

#### Acceptance Criteria — Secure Version (`src/portal_secure.asp`):
- [ ] **[FIX: SEC-07]** Use `Server.CreateObject("MSXML2.DOMDocument.6.0")` with `xmlDoc.resolveExternals = False`, `xmlDoc.validateOnParse = False`, and `xmlDoc.setProperty "ProhibitDTD", True`.
- [ ] **[FIX: SEC-02]** Encode extracted `<ClaimId>` and `<DiagnosisCode>` values with `Server.HTMLEncode(val & "")` before rendering in HTML.

---

## Feature 3.3: Partner Clinic Status Checker

### US-07: Check External Clinic Endpoint Health Status
**As a** portal user,
**I want** to query the availability of a partner clinic HTTP/HTTPS endpoint,
**So that** I can verify external system uptime before scheduling appointments.

#### Acceptance Criteria — Vulnerable Version (`src/portal_vulnerable.asp`):
- [ ] **[VULN: SEC-10]** Pass `Request.Form("clinicUrl")` directly into `MSXML2.ServerXMLHTTP` (`http.open "GET", clinicUrl, False`), enabling SSRF against internal endpoints (e.g., `http://127.0.0.1` or `http://169.254.169.254`).

#### Acceptance Criteria — Secure Version (`src/portal_secure.asp`):
- [ ] **[FIX: SEC-10]** Validate `clinicUrl` against an explicit allowlist of approved partner clinic HTTPS URLs before initiating any outbound `ServerXMLHTTP` request.
