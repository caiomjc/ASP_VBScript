# Spec-Driven Development (SDD): Classic ASP & VBScript Security Remediation Lab

## 1. Purpose & Cursor Execution Guardrails
This specification defines a self-contained **Classic ASP (VBScript) + SQL Server** security remediation lab ("MedLegacy Patient Portal"). It is designed to be used with **Cursor** (Composer / Agent) to generate both an intentionally vulnerable baseline (`portal_vulnerable.asp`) and a fully remediated reference version (`portal_secure.asp`) with identical business functionality.

### Strict VBScript & Classic ASP Rules for Cursor
When generating or editing `.asp` files from this spec, enforce these language-specific rules:
1. **Always declare `<% Option Explicit %>`** at line 1 of every `.asp` file before any HTML or includes. Declare every variable with `Dim`.
2. **Object Assignment Requires `Set`:** Always use `Set obj = Server.CreateObject(...)` and `Set rs = cmd.Execute()`. Always clean up objects (`rs.Close`, `Set rs = Nothing`, `conn.Close`, `Set conn = Nothing`).
3. **No Short-Circuit Logical Operators:** VBScript `And` and `Or` evaluate both operands. Never write `If Not rs Is Nothing And Not rs.EOF Then`. Always use nested `If` blocks.
4. **Subroutine vs. Function Parentheses:** Do not use parentheses when calling a `Sub` without `Call` (use `Response.Write "text"` or `Call MySub(a, b)`). Always use parentheses when assigning a `Function` return value (`x = Server.HTMLEncode(y)`).
5. **Null-Safe Strings:** Database fields (`rs("Col")`) can return `Null`, causing `Type mismatch` in `Server.HTMLEncode()`. Always coerce with `& ""` (e.g., `Server.HTMLEncode(rs("Col") & "")`).
6. **Terminate After Redirects:** Always follow `Response.Redirect "..."` with `Response.End` so IIS stops executing server-side code.
7. **Avoid Ambiguous `Request("key")`:** Always specify the exact collection: `Request.QueryString("key")`, `Request.Form("key")`, or `Request.Cookies("key")`.

---

## 2. Master Vulnerability Reference List (SEC-01 to SEC-10)

| ID | Vulnerability | What It Is | Classic ASP Remediation Pattern |
| :--- | :--- | :--- | :--- |
| **SEC-01** | **SQL Injection (SQLi)** | Untrusted input concatenated into SQL strings lets attackers alter query logic to read, modify, or delete data. | Replace string concatenation with `ADODB.Command` (`CommandType = 1` or `4`) and typed `CreateParameter` calls. |
| **SEC-02** | **Cross-Site Scripting (XSS)** | Unencoded user input rendered in HTML executes malicious JavaScript in a victim's browser. | Wrap all dynamic output (HTML body and attributes) in `Server.HTMLEncode(val & "")`. |
| **SEC-03** | **Path Traversal** | File path input containing `../` sequences escapes the intended folder to read/overwrite sensitive server files (e.g., `web.config`). | Strip directory components with `Scripting.FileSystemObject.GetFileName()` and enforce an extension allowlist. |
| **SEC-04** | **Broken Access Control / IDOR** | Missing authorization checks or missing `Response.End` after redirects allow unauthorized users to access records by changing IDs. | Call `Response.End` immediately after `Response.Redirect`; scope all SQL queries to `Session("PatientId")`. |
| **SEC-05** | **Cross-Site Request Forgery (CSRF)** | State-changing `POST` actions accept requests without verifying that the form originated from the authenticated user's session. | Generate a random token in `Session("CsrfToken")`, embed it in a hidden `<input>`, and validate on `POST`. |
| **SEC-06** | **Command Injection** | User input passed into OS shell execution (`WScript.Shell`) lets attackers run arbitrary system commands on the server. | Avoid shell commands; if unavoidable, validate input against a strict alphanumeric allowlist before execution. |
| **SEC-07** | **XML External Entity (XXE)** | XML parsers configured to resolve external entities allow attackers to read local files or probe internal networks via XML uploads. | Use `MSXML2.DOMDocument.6.0` with `resolveExternals = False`, `validateOnParse = False`, and `ProhibitDTD = True`. |
| **SEC-08** | **Insecure Deserialization / State Tampering** | Trusting client-controlled serialized blobs or unverified role/state cookies allows privilege escalation or payload tampering. | Never trust client-side state/role cookies; store authorization roles exclusively in server-side `Session` variables. |
| **SEC-09** | **Sensitive Data Exposure & Weak Crypto** | Passwords hashed with MD5/SHA-1, verbose IIS/SQL errors, or cookies lacking `HttpOnly`/`Secure` expose PHI and credentials. | Use strong hashing/encryption, catch errors without printing `Err.Description` or SQL strings, and enforce `HttpOnly`/`Secure` cookies. |
| **SEC-10** | **Open Redirect & SSRF** | Unvalidated `returnUrl` parameters redirect users to phishing sites; unvalidated server HTTP calls let attackers hit internal IPs. | Enforce local relative paths (`Left(url, 1) = "/"` and `Left(url, 2) <> "//"`) for redirects; allowlist hostnames for `ServerXMLHTTP`. |

---

## 3. Use Case Specification: "MedLegacy Patient Portal"

### 3.1 Domain Context
A legacy healthcare patient portal where patients log in, view/update their profile and medical notes, download lab report PDFs, submit XML insurance claims, and check external clinic status endpoints. This mirrors a realistic HIPAA-adjacent legacy enterprise environment.

### 3.2 Target Repository Structure
```text
/MedLegacyPortal
├── setup.sql                  # SQL Server schema + realistic seed data
├── portal_vulnerable.asp      # Single-page app with SEC-01 through SEC-10 flaws
├── portal_secure.asp        # Remediated version with identical UI & business behavior
├── reports/
│   └── lab_report_101.txt     # Sample dummy lab report file for download testing
└── README.md                  # Local IIS / IIS Express setup & testing guide
```

### 3.3 Database Schema (`setup.sql`)
1. **`Patients` Table:**
   * `PatientId` (`INT PRIMARY KEY IDENTITY(1,1)`)
   * `Email` (`VARCHAR(150) UNIQUE NOT NULL`)
   * `PasswordHash` (`VARCHAR(256) NOT NULL`) — *Seeded with weak MD5 hash in vulnerable flow vs. salted SHA-256 in secure flow*
   * `FullName` (`NVARCHAR(150) NOT NULL`)
   * `Role` (`VARCHAR(20) NOT NULL DEFAULT 'Patient'`)
   * `MedicalNotes` (`NVARCHAR(MAX) NULL`) — *Contains sensitive PHI + XSS test payload*
   * `SSNLast4` (`CHAR(4) NOT NULL`)
2. **`LabReports` Table:**
   * `ReportId` (`INT PRIMARY KEY IDENTITY(101,1)`)
   * `PatientId` (`INT FOREIGN KEY REFERENCES Patients(PatientId)`)
   * `Title` (`NVARCHAR(150) NOT NULL`)
   * `FileName` (`VARCHAR(100) NOT NULL`)
   * `CreatedAt` (`DATETIME DEFAULT GETDATE()`)

### 3.4 Functional Modules & Side-by-Side Requirements

#### Module A: Authentication, Session & Redirects (`SEC-01`, `SEC-08`, `SEC-09`, `SEC-10`)
* **Business Behavior:** Authenticates a patient via email/password, establishes session state, and redirects to `returnUrl` (or dashboard).
* **Vulnerable (`portal_vulnerable.asp`):**
  * Concatenates `Email` and `MD5(Password)` directly into `SELECT * FROM Patients WHERE Email = '...' AND PasswordHash = '...'` (`SEC-01`, `SEC-09`).
  * Stores user role in a plain cookie `Response.Cookies("UserRole") = rs("Role")` and trusts `Request.Cookies("UserRole")` for admin features (`SEC-08`).
  * Redirects directly to `Request.QueryString("returnUrl")` without validation (`SEC-10`).
  * On DB error, prints raw `Err.Description` and the full SQL query to the browser (`SEC-09`).
* **Secure (`portal_secure.asp`):**
  * Uses `ADODB.Command` with typed `adVarChar` parameters (`SEC-01`) and salted SHA-256 verification (`SEC-09`).
  * Stores `Session("PatientId")` and `Session("UserRole")` strictly on the server; marks session cookies `HttpOnly` and `Secure` (`SEC-08`, `SEC-09`).
  * Validates `returnUrl` starts with `/` and not `//` or `http` before redirecting (`SEC-10`).
  * Logs errors server-side and renders a generic user-friendly message (`SEC-09`).

#### Module B: Profile & Medical Notes Viewer/Editor (`SEC-02`, `SEC-04`, `SEC-05`)
* **Business Behavior:** Displays the logged-in patient's profile and lets them update their `Email` and `MedicalNotes`.
* **Vulnerable (`portal_vulnerable.asp`):**
  * Auth guard checks `If Session("PatientId") = "" Then Response.Redirect "portal_vulnerable.asp"` **without** `Response.End` (`SEC-04`).
  * Renders `<%= rs("MedicalNotes") %>` and `<%= Request.QueryString("msg") %>` without encoding (`SEC-02`).
  * Processes `POST` profile updates without verifying any CSRF token (`SEC-05`).
* **Secure (`portal_secure.asp`):**
  * Calls `Response.End` immediately after `Response.Redirect` (`SEC-04`).
  * Encodes all outputs with `Server.HTMLEncode(val & "")` (`SEC-02`).
  * Generates a per-session `Session("CsrfToken")`, renders it in `<input type="hidden" name="csrf_token">`, and rejects `POST` requests if tokens do not match (`SEC-05`).

#### Module C: Lab Report File Download (`SEC-03`, `SEC-04`)
* **Business Behavior:** Downloads a requested lab report file from `/reports/`.
* **Vulnerable (`portal_vulnerable.asp`):**
  * Queries `LabReports` by `Request.QueryString("reportId")` without filtering by `Session("PatientId")` (`SEC-04` IDOR).
  * Opens file via `Server.MapPath("reports/" & Request.QueryString("file"))`, allowing `?file=../setup.sql` (`SEC-03` Path Traversal).
* **Secure (`portal_secure.asp`):**
  * Queries `WHERE ReportId = ? AND PatientId = ?` using `Session("PatientId")` (`SEC-04`).
  * Resolves filename from the DB record (never raw user path), sanitizes with `fso.GetFileName()`, and verifies `.txt`/`.pdf` extension (`SEC-03`).

#### Module D: Legacy PDF Watermark / Diagnostics Tool (`SEC-06`)
* **Business Behavior:** Runs a server-side diagnostic/watermark command for a report reference ID.
* **Vulnerable (`portal_vulnerable.asp`):**
  * Concatenates `Request.Form("reportRef")` directly into `CreateObject("WScript.Shell").Run("cmd.exe /c echo Watermarking " & reportRef)` (`SEC-06`).
* **Secure (`portal_secure.asp`):**
  * Validates `reportRef` against a strict regex (`^[A-Za-z0-9\-]{1,20}$`) and performs the operation natively in VBScript without invoking `cmd.exe` (`SEC-06`).

#### Module E: XML Insurance Claim Importer (`SEC-07`)
* **Business Behavior:** Accepts pasted XML claim data and extracts `<ClaimId>` and `<DiagnosisCode>`.
* **Vulnerable (`portal_vulnerable.asp`):**
  * Loads XML using `Server.CreateObject("MSXML2.DOMDocument")` with `resolveExternals = True` and `validateOnParse = True` (`SEC-07`).
* **Secure (`portal_secure.asp`):**
  * Uses `Server.CreateObject("MSXML2.DOMDocument.6.0")`, sets `xmlDoc.resolveExternals = False`, `xmlDoc.validateOnParse = False`, `xmlDoc.setProperty "ProhibitDTD", True`, and encodes extracted node text with `Server.HTMLEncode()` (`SEC-07`, `SEC-02`).

#### Module F: External Clinic Status Checker (`SEC-10`)
* **Business Behavior:** Fetches status from a partner clinic health-check URL.
* **Vulnerable (`portal_vulnerable.asp`):**
  * Passes `Request.Form("clinicUrl")` directly into `MSXML2.ServerXMLHTTP.open "GET", clinicUrl, False` (`SEC-10` SSRF).
* **Secure (`portal_secure.asp`):**
  * Validates `clinicUrl` against an explicit allowlist of approved clinic HTTPS endpoints before making the outbound request (`SEC-10`).

---

## 4. Cursor Implementation Prompt
Copy and paste the prompt below into **Cursor** alongside this Markdown file:

> Read `@SDD-Classic-ASP-Security-Lab.md` carefully. Generate all 5 files (`setup.sql`, `portal_vulnerable.asp`, `portal_secure.asp`, `reports/lab_report_101.txt`, and `README.md`) following every VBScript guardrail in Section 1 and every functional/security requirement in Section 3.
>
> Requirements for generation:
> 1. Add clear inline comments (`' [VULN: SEC-XX]` in `portal_vulnerable.asp` and `' [FIX: SEC-XX]` in `portal_secure.asp`) marking every vulnerability and remediation.
> 2. Ensure both `.asp` files share the exact same HTML layout and CSS styling so they can be compared side-by-side.
> 3. After generating the files, verify that neither `.asp` file violates any VBScript rule in Section 1 (such as missing `Option Explicit`, missing `Set` on objects, or single-line `And`/`Or` null checks).
