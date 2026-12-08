# EPIC-02: Medical Records & Lab Report Downloads

**Goal:** Enable patients to view and update their profile details and medical notes, as well as download lab reports inside `src/`, demonstrating flaws and fixes for Broken Access Control, XSS, CSRF, and Path Traversal.
**Target Solution Folder:** `src/`
**Technical References:** `@Docs/Reference/sdd-medlegacy-lab.md` (Sections 1 and 3.4 Modules B & C) and `@Docs/Reference/vulnerabilities-reference.md`.

---

## Feature 2.1: Profile & Medical Notes Viewer/Editor

### US-03: View and Update Patient Profile & Medical Notes
**As an** authenticated patient,
**I want** to view and edit my email address and `MedicalNotes`,
**So that** I can keep my clinical history up to date in the portal.

#### Acceptance Criteria — Vulnerable Version (`src/portal_vulnerable.asp`):
- [ ] **[VULN: SEC-04]** Check `If Session("PatientId") = "" Then Response.Redirect "portal_vulnerable.asp"` **without** calling `Response.End` immediately afterward.
- [ ] **[VULN: SEC-02]** Render `<%= rs("MedicalNotes") %>`, `<%= rs("FullName") %>`, and status messages from `Request.QueryString("msg")` directly in HTML without `Server.HTMLEncode`.
- [ ] **[VULN: SEC-05]** Process `POST` profile update requests without generating or validating an anti-CSRF token.

#### Acceptance Criteria — Secure Version (`src/portal_secure.asp`):
- [ ] **[FIX: SEC-04]** Call `Response.End` immediately after `Response.Redirect` in the authentication guard and scope all profile queries to `Session("PatientId")`.
- [ ] **[FIX: SEC-02]** Encode all dynamic outputs in HTML body and attributes using `Server.HTMLEncode(val & "")` (null-safe string coercion).
- [ ] **[FIX: SEC-05]** Generate a per-session random token in `Session("CsrfToken")`, embed it in a hidden `<input type="hidden" name="csrf_token">`, and reject `POST` requests if tokens do not match.

---

## Feature 2.2: Lab Report File Download

### US-04: List and Download Lab Report Files
**As an** authenticated patient,
**I want** to view my list of reports from the `LabReports` table and download the corresponding files from `src/reports/`,
**So that** I can review my lab test results.

#### Acceptance Criteria — Vulnerable Version (`src/portal_vulnerable.asp`):
- [ ] **[VULN: SEC-04]** Query `LabReports` filtering only by `Request.QueryString("reportId")` without verifying ownership against `Session("PatientId")` (IDOR).
- [ ] **[VULN: SEC-03]** Open files via `Server.MapPath("reports/" & Request.QueryString("file"))`, allowing Path Traversal payloads (e.g., `?file=../../Docs/Scripts/setup.sql`).

#### Acceptance Criteria — Secure Version (`src/portal_secure.asp`):
- [ ] **[FIX: SEC-04]** Query the database using `ADODB.Command` with `WHERE ReportId = ? AND PatientId = ?` bound to `Session("PatientId")`.
- [ ] **[FIX: SEC-03]** Retrieve the filename strictly from the database record (never from raw URL parameters), sanitize it using `fso.GetFileName()`, and enforce an extension allowlist (`.txt` or `.pdf`).
