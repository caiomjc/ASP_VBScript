# Classic ASP & Legacy .NET Web Application Main Vulnerabilities

> **Note:** While these 10 vulnerabilities are critical in **Classic ASP / VBScript**, several (such as Insecure Deserialization and advanced XML/JSON handling) also apply broadly across **ASP.NET Web Forms (ASPX), ASP.NET MVC, and SQL Server** codebases.

---

## Quick Reference Overview

1. **SQL Injection (SQLi):** Untrusted user input is concatenated directly into a database query string, allowing an attacker to alter the SQL logic to read, modify, or delete unauthorized database data.
2. **Cross-Site Scripting (XSS):** Malicious JavaScript is injected into a web page and executed in another user's browser, letting attackers steal session cookies, impersonate users, or manipulate the UI.
3. **Path Traversal:** User-controlled file paths containing sequences like `../` trick the server into reading or overwriting sensitive system files (like `web.config`) outside the intended folder.
4. **Broken Access Control / IDOR:** The application fails to verify whether the logged-in user actually has permission to perform an action or view a specific record ID (e.g., changing `?invoiceId=101` to `102` in the URL).
5. **Cross-Site Request Forgery (CSRF):** A malicious website tricks a logged-in user's browser into silently submitting an unwanted state-changing request (like changing an email or password) using their active session cookie.
6. **Command Injection:** User input is passed directly into an operating system shell command (`cmd.exe` or PowerShell), allowing attackers to run arbitrary system commands on the web server.
7. **XML External Entity (XXE) Injection:** A misconfigured XML parser processes external entity references inside uploaded XML/SOAP payloads, enabling attackers to read local server files or probe internal network services.
8. **Insecure Deserialization:** The application reconstructs objects from untrusted, tampered byte streams or JSON with type metadata, which can trigger arbitrary code execution on the server during deserialization.
9. **Sensitive Data Exposure & Weak Crypto:** Confidential data (like passwords, tokens, or HIPAA medical records) is leaked through verbose error messages, unencrypted channels, insecure cookies, or outdated algorithms like MD5, SHA-1, and DES.
10. **Open Redirect & SSRF:** *Open Redirect* tricks users into visiting phishing sites via unvalidated `returnUrl` parameters; *SSRF (Server-Side Request Forgery)* tricks the server itself into making HTTP requests to internal, restricted systems.

---

## Detailed Remediation Patterns

### 1. SQL Injection (SQLi)
Legacy Classic ASP almost always concatenates strings directly into `conn.Execute(...)`.

* **Vulnerable (Classic ASP):**
  ```vbscript
  Dim userId, sql, rs
  userId = Request.QueryString("id")
  sql = "SELECT Email FROM Users WHERE UserId = " & userId
  Set rs = conn.Execute(sql)
  ```
* **Remediated (`ADODB.Command` with `adParamInput`):**
  ```vbscript
  Dim cmd, rs, userId
  userId = CLng(Request.QueryString("id")) ' Enforce type early if numeric

  Set cmd = Server.CreateObject("ADODB.Command")
  Set cmd.ActiveConnection = conn
  cmd.CommandType = 1 ' adCmdText (use 4 for adCmdStoredProc)
  cmd.CommandText = "SELECT Email FROM Users WHERE UserId = ?"

  ' CreateParameter(Name, Type, Direction, Size, Value)
  ' 3 = adInteger, 200 = adVarChar, 1 = adParamInput
  cmd.Parameters.Append cmd.CreateParameter("@UserId", 3, 1, , userId)

  Set rs = cmd.Execute()
  ```

---

### 2. Cross-Site Scripting (XSS)
Classic ASP has **no automatic output encoding**. Any reflected or stored user data written to HTML is an XSS vector.

* **Vulnerable (Classic ASP):**
  ```html
  <p>Welcome, <%= Request.Form("username") %></p>
  <input type="text" name="city" value="<%= rs("City") %>" />
  ```
* **Remediated:**
  ```html
  <p>Welcome, <%= Server.HTMLEncode(Request.Form("username") & "") %></p>
  <input type="text" name="city" value="<%= Server.HTMLEncode(rs("City") & "") %>" />
  ```
  *Tip:* Appending `& ""` before passing a database field (`rs("City")`) into `Server.HTMLEncode` prevents a runtime `Type mismatch` error if the column is `Null`.

---

### 3. Path Traversal
Classic ASP apps often read/write files using `Scripting.FileSystemObject` combined with `Server.MapPath`.

* **Vulnerable:**
  ```vbscript
  Dim fileName, fullPath
  fileName = Request.QueryString("file") ' e.g., "../../web.config"
  fullPath = Server.MapPath("/uploads/" & fileName)
  ```
* **Remediated:** Strip directory paths using `FileSystemObject.GetFileName` and validate against an allowlist of extensions:
  ```vbscript
  Dim fso, rawFile, safeFile, fullPath
  Set fso = Server.CreateObject("Scripting.FileSystemObject")
  rawFile = Request.QueryString("file")
  safeFile = fso.GetFileName(rawFile) ' Strips any "../" traversal sequences
  fullPath = Server.MapPath("/uploads/" & safeFile)
  ```

---

### 4. Broken Access Control / IDOR
* **Classic ASP Redirect Pitfall:** Ensure authorization include files (`<!-- #include file="check_auth.asp" -->`) call `Response.End` immediately after `Response.Redirect("login.asp")`; otherwise, IIS continues executing the rest of the script on the server.
* **Data-Level Scoping:** Always scope database queries to the authenticated user's session (`WHERE InvoiceId = ? AND AccountId = ?` using `Session("AccountId")`).
* **ASP.NET:** Enforce `[Authorize]` attributes and verify resource ownership before returning records.

---

### 5. Cross-Site Request Forgery (CSRF)
* **Classic ASP:** Generate a cryptographically random token in `Session("CsrfToken")`, embed it in a hidden `<input>` field, and validate it on `POST` before executing state-changing logic.
* **ASP.NET MVC / Web Forms:** Enforce `[ValidateAntiForgeryToken]` on MVC `POST` actions, or set `Page.ViewStateUserKey = Session.SessionID` in Web Forms `Page_Init`.

---

### 6. Command Injection
* **What to look for:** User input concatenated into `WScript.Shell` (`shell.Run` / `shell.Exec`) in Classic ASP, or `System.Diagnostics.Process.Start` in .NET.
* **How to fix:** Avoid shell execution by using native libraries. If unavoidable, pass arguments as a structured list (`ProcessStartInfo.ArgumentList` in .NET) and validate input against a strict alphanumeric allowlist.

---

### 7. XML External Entity (XXE) Injection
* **Classic ASP:** Set `xmlDoc.resolveExternals = False` and `xmlDoc.validateOnParse = False` (prefer `MSXML2.DOMDocument.6.0`).
* **.NET Framework:** Explicitly set `XmlReaderSettings.DtdProcessing = DtdProcessing.Prohibit` and `XmlResolver = null`.

---

### 8. Insecure Deserialization
* **What to look for:** `BinaryFormatter`, `LosFormatter`, `ObjectStateFormatter`, `SoapFormatter`, `NetDataContractSerializer`, or `Newtonsoft.Json` with `TypeNameHandling.All` / `Auto` / `Objects`.
* **How to fix:** Replace with safe data-only serializers (`System.Text.Json` or `Newtonsoft.Json` with `TypeNameHandling.None`) and strict DTO models.

---

### 9. Sensitive Data Exposure & Weak Cryptography
* **What to look for:** `MD5`, `SHA1`, `DES`, `3DES`, `ECB` cipher mode, XOR obfuscation, cookies missing `HttpOnly`/`Secure`/`SameSite`, sensitive tokens in URL query strings, and detailed errors (`customErrors mode="Off"`).
* **How to fix:** Use `SHA-256`/`SHA-512` (or `PBKDF2`/`Argon2` for passwords) and `AES-GCM`/`AES-CBC` with random IVs; enforce `httpOnlyCookies="true"` and `requireSSL="true"` in `web.config`; disable verbose client errors.

---

### 10. Open Redirect & Server-Side Request Forgery (SSRF)
* **Open Redirect:** Use `Url.IsLocalUrl(returnUrl)` in ASP.NET MVC, or enforce relative paths starting with `/` (and not `//`) in Classic ASP before calling `Response.Redirect`.
* **SSRF:** Validate URLs passed to `MSXML2.ServerXMLHTTP`, `WebClient`, or `HttpClient` against a strict domain allowlist and block internal/private IP ranges (e.g., `127.0.0.1`, `169.254.169.254`, `10.0.0.0/8`).
