<% Option Explicit %>
<!--#include file="includes/md5.inc.asp"-->
<%
' MedLegacy Patient Portal - Vulnerable (US-01..07: auth, profile, reports, watermark, XML, clinic SSRF)

Const DB_SERVER   = "localhost\SQLEXPRESS"
Const DB_NAME     = "MedLegacyDB"
Const DB_USE_WINDOWS_AUTH = False
Const DB_UID      = "MedLegacyApp"
Const DB_PWD      = "ChangeMe_LabOnly123!"

Const PORTAL_SELF = "portal_vulnerable.asp"

Dim lastDbConnectionError

Function BuildConnectionString(providerName, includeCatalog)
  Dim connStr
  If DB_USE_WINDOWS_AUTH Then
    connStr = "Provider=" & providerName & ";Data Source=" & DB_SERVER & ";Integrated Security=SSPI;"
  Else
    connStr = "Provider=" & providerName & ";Data Source=" & DB_SERVER & _
              ";User ID=" & DB_UID & ";Password=" & DB_PWD & ";"
  End If
  If includeCatalog Then
    connStr = connStr & "Initial Catalog=" & DB_NAME & ";"
  End If
  BuildConnectionString = connStr
End Function

Function GetDbConnection()
  Dim conn, connStr, providers, i, p, errDesc, rsWho, who
  providers = Array("MSOLEDBSQL", "MSOLEDBSQL.19", "SQLOLEDB")
  lastDbConnectionError = ""
  errDesc = ""
  For i = 0 To UBound(providers)
    p = providers(i)
    Set conn = Server.CreateObject("ADODB.Connection")
    ' Connect without catalog first so we can report the Windows/SQL identity on failure
    connStr = BuildConnectionString(p, False)
    On Error Resume Next
    conn.Open connStr
    If Err.Number <> 0 Then
      errDesc = "Provider " & p & ": " & Err.Description
      Err.Clear
      Set conn = Nothing
    Else
      who = ""
      Set rsWho = conn.Execute("SELECT SYSTEM_USER AS who")
      If Err.Number = 0 Then
        If Not rsWho Is Nothing Then
          If Not rsWho.EOF Then
            who = rsWho("who") & ""
          End If
          rsWho.Close
          Set rsWho = Nothing
        End If
      End If
      Err.Clear
      conn.DefaultDatabase = DB_NAME
      If Err.Number = 0 Then
        Set GetDbConnection = conn
        Exit Function
      End If
      errDesc = "Provider " & p & ": connected as [" & who & "] but cannot open database " & DB_NAME & ". " & Err.Description
      Err.Clear
      conn.Close
      Set conn = Nothing
    End If
  Next
  lastDbConnectionError = errDesc
  Set GetDbConnection = Nothing
End Function

Sub CloseDbConnection(conn)
  If Not conn Is Nothing Then
    If conn.State = 1 Then
      conn.Close
    End If
    Set conn = Nothing
  End If
End Sub

' Pure VBScript MD5 (includes/md5.inc.asp) — no .NET COM required
Function ComputeMd5Hex(plainText)
  ComputeMd5Hex = MD5(plainText)
End Function

Sub HandleLoginVulnerable()
  Dim email, password, sql, md5Hex, rs, loginOk
  email = Request.Form("email") & ""
  password = Request.Form("password") & ""
  loginEmailValue = email
  loginOk = False

  If returnUrl = "" Then
    returnUrl = Request.Form("returnUrl") & ""
  End If
  If returnUrl = "" Then
    returnUrl = Request.QueryString("returnUrl") & ""
  End If

  ' [VULN: SEC-01] Dynamic SQL — do not parameterize
  md5Hex = ComputeMd5Hex(password)
  sql = "SELECT PatientId, Email, PasswordHash, FullName, Role, MedicalNotes, SSNLast4 " & _
        "FROM dbo.Patients WHERE Email = '" & email & "' AND PasswordHash = '" & md5Hex & "'"

  Set conn = GetDbConnection()
  If conn Is Nothing Then
    ' [VULN: SEC-09] Expose technical failure details
    loginErrDescription = lastDbConnectionError
    If loginErrDescription = "" Then
      loginErrDescription = "Database connection failed."
    End If
    loginSqlDisplay = sql
    Exit Sub
  End If

  On Error Resume Next
  Set rs = conn.Execute(sql)
  If Err.Number <> 0 Then
    ' [VULN: SEC-09]
    loginErrDescription = Err.Description
    loginSqlDisplay = sql
    Err.Clear
    Call CloseDbConnection(conn)
    Exit Sub
  End If
  Err.Clear

  If Not rs Is Nothing Then
    If Not rs.EOF Then
      loginOk = True
      Session("PatientId") = rs("PatientId")
      Session("Email") = rs("Email") & ""
      Session("FullName") = rs("FullName") & ""

      ' [VULN: SEC-08] Role in client cookie — no HttpOnly/Secure flags
      Response.Cookies("UserRole") = rs("Role") & ""

      On Error Resume Next
      rs.Close
      Set rs = Nothing
      Err.Clear
      Call CloseDbConnection(conn)

      ' [VULN: SEC-10] Open redirect — no validation
      If returnUrl <> "" Then
        Response.Redirect returnUrl
        ' [VULN: SEC-04] Missing Response.End after redirect (lab intentional)
      Else
        Response.Redirect PORTAL_SELF & "?view=dashboard"
        ' [VULN: SEC-04] Missing Response.End
      End If
    Else
      On Error Resume Next
      rs.Close
      Set rs = Nothing
      Err.Clear
      Call CloseDbConnection(conn)
      loginMessage = "Invalid email or password."
    End If
  Else
    Call CloseDbConnection(conn)
    loginMessage = "Invalid email or password."
  End If
End Sub

Sub RequireAuthenticatedPatient()
  Dim pid
  pid = Session("PatientId") & ""
  If pid = "" Then
    Response.Redirect PORTAL_SELF
    ' [VULN: SEC-04] Intentionally missing Response.End — execution may continue
  End If
End Sub

Sub LoadProfileVulnerable()
  Dim localConn, rs, sql, pid
  Call RequireAuthenticatedPatient()
  pid = Session("PatientId") & ""
  If pid = "" Then
    Exit Sub
  End If
  sql = "SELECT Email, FullName, MedicalNotes, SSNLast4 FROM dbo.Patients WHERE PatientId = " & pid
  Set localConn = GetDbConnection()
  If localConn Is Nothing Then
    profileUpdateMessage = "Unable to load profile."
    Exit Sub
  End If
  On Error Resume Next
  Set rs = localConn.Execute(sql)
  If Err.Number = 0 Then
    If Not rs Is Nothing Then
      If Not rs.EOF Then
        profileEmail = rs("Email") & ""
        profileFullName = rs("FullName") & ""
        profileMedicalNotes = rs("MedicalNotes") & ""
        profileSSNLast4 = rs("SSNLast4") & ""
      End If
      rs.Close
      Set rs = Nothing
    End If
  End If
  Err.Clear
  Call CloseDbConnection(localConn)
End Sub

Sub HandleProfileUpdateVulnerable()
  Dim localConn, sql, pid, newEmail, newNotes
  ' [VULN: SEC-05] No CSRF token validation
  Call RequireAuthenticatedPatient()
  pid = Session("PatientId") & ""
  If pid = "" Then
    Exit Sub
  End If
  newEmail = Request.Form("email") & ""
  newNotes = Request.Form("medical_notes") & ""
  sql = "UPDATE dbo.Patients SET Email = '" & Replace(newEmail, "'", "''") & "', " & _
        "MedicalNotes = N'" & Replace(newNotes, "'", "''") & "' WHERE PatientId = " & pid
  Set localConn = GetDbConnection()
  If localConn Is Nothing Then
    profileUpdateMessage = "Unable to save profile."
    Exit Sub
  End If
  On Error Resume Next
  localConn.Execute sql
  If Err.Number <> 0 Then
    profileUpdateMessage = Err.Description
    Err.Clear
    Call CloseDbConnection(localConn)
    Exit Sub
  End If
  Err.Clear
  Call CloseDbConnection(localConn)
  Session("Email") = newEmail
  Response.Redirect PORTAL_SELF & "?msg=Profile+updated"
  ' [VULN: SEC-04] Missing Response.End after redirect
End Sub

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

Sub HandleLabDownloadVulnerable()
  Dim fso, fullPath, fileParam, reportId, localConn, rs, sql
  Call RequireAuthenticatedPatient()
  fileParam = Request.QueryString("file") & ""
  reportId = Request.QueryString("reportId") & ""

  ' [VULN: SEC-04] Lookup by reportId only — not tied to Session("PatientId")
  If reportId <> "" Then
    sql = "SELECT Title, FileName FROM dbo.LabReports WHERE ReportId = " & reportId
    Set localConn = GetDbConnection()
    If Not localConn Is Nothing Then
      On Error Resume Next
      Set rs = localConn.Execute(sql)
      If Not rs Is Nothing Then
        rs.Close
        Set rs = Nothing
      End If
      Err.Clear
      Call CloseDbConnection(localConn)
    End If
  End If

  ' [VULN: SEC-03] Join user path onto physical reports folder (allows ..\ traversal).
  ' Demo with file=../web.config (site root). Paths outside src\ often 404 due to ACLs.
  Set fso = Server.CreateObject("Scripting.FileSystemObject")
  fullPath = fso.GetAbsolutePathName(Server.MapPath("reports") & "\" & Replace(fileParam, "/", "\"))
  If fso.FileExists(fullPath) Then
    Call WriteTextFileToResponse(fso, fullPath)
  Else
    Response.Status = "404 Not Found"
    Response.Write "File not found: " & Server.HTMLEncode(fullPath & "")
    Response.End
  End If
  Set fso = Nothing
End Sub

Sub LoadLabReportListVulnerable()
  Dim localConn, rs, sql, rowsHtml
  Call RequireAuthenticatedPatient()
  reportsTableHtml = ""
  rowsHtml = ""
  ' [VULN: SEC-04] List all reports — no Session PatientId filter (IDOR demo)
  sql = "SELECT ReportId, PatientId, Title, FileName FROM dbo.LabReports ORDER BY ReportId"
  Set localConn = GetDbConnection()
  If localConn Is Nothing Then
    reportsTableHtml = "<tr><td colspan=""4"">Unable to load reports.</td></tr>"
    Exit Sub
  End If
  On Error Resume Next
  Set rs = localConn.Execute(sql)
  If Err.Number = 0 Then
    If Not rs Is Nothing Then
      Do While Not rs.EOF
        rowsHtml = rowsHtml & "<tr>"
        rowsHtml = rowsHtml & "<td>" & Server.HTMLEncode(rs("ReportId") & "") & "</td>"
        rowsHtml = rowsHtml & "<td>" & Server.HTMLEncode(rs("Title") & "") & "</td>"
        rowsHtml = rowsHtml & "<td>" & Server.HTMLEncode(rs("PatientId") & "") & "</td>"
        rowsHtml = rowsHtml & "<td><a href=""" & PORTAL_SELF & "?action=download&amp;reportId=" & _
                   Server.HTMLEncode(rs("ReportId") & "") & "&amp;file=" & Server.URLEncode(rs("FileName") & "") & _
                   """>Download</a></td>"
        rowsHtml = rowsHtml & "</tr>"
        rs.MoveNext
      Loop
      rs.Close
      Set rs = Nothing
    End If
  End If
  Err.Clear
  Call CloseDbConnection(localConn)
  If rowsHtml = "" Then
    rowsHtml = "<tr><td colspan=""4"">No reports found.</td></tr>"
  End If
  reportsTableHtml = rowsHtml
End Sub

Sub HandleWatermarkVulnerable()
  Dim shell, reportRef, cmdLine, exitCode
  Call RequireAuthenticatedPatient()
  reportRef = Request.Form("reportRef") & ""
  reportRefValue = reportRef

  On Error Resume Next
  Set shell = Server.CreateObject("WScript.Shell")
  If Err.Number <> 0 Then
    watermarkMessage = "WScript.Shell unavailable: " & Err.Description
    watermarkResultMarkup = "<pre>" & watermarkMessage & "</pre>"
    Err.Clear
    Exit Sub
  End If
  ' [VULN: SEC-06] User input concatenated into cmd.exe command line
  cmdLine = "cmd.exe /c echo Watermarking " & reportRef
  exitCode = shell.Run(cmdLine, 0, True)
  Set shell = Nothing
  Err.Clear

  watermarkMessage = "Shell completed with exit code: " & exitCode & " | cmd: " & cmdLine
  watermarkResultMarkup = "<pre>" & watermarkMessage & "</pre>"
End Sub

Sub HandleClaimImportVulnerable()
  Dim xmlDoc, xmlPayload, claimIdNode, diagNode
  Call RequireAuthenticatedPatient()
  claimParseAttempted = True
  claimId = ""
  diagnosisCode = ""
  claimErrorMessage = ""
  xmlPayload = Request.Form("claim_xml") & ""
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
      If claimIdNode.text <> "" Then
        claimId = claimIdNode.text
      End If
    End If
    Set diagNode = xmlDoc.selectSingleNode("//DiagnosisCode")
    If Not diagNode Is Nothing Then
      If diagNode.text <> "" Then
        diagnosisCode = diagNode.text
      End If
    End If
    Set claimIdNode = Nothing
    Set diagNode = Nothing
  Else
    claimErrorMessage = xmlDoc.parseError.reason
  End If
  Set xmlDoc = Nothing

  ' [VULN: SEC-02] Raw extracted values (also shows XXE entity expansion)
  claimIdDisplay = claimId
  diagnosisCodeDisplay = diagnosisCode
  claimErrorDisplay = claimErrorMessage
End Sub

Sub HandleClinicStatusVulnerable()
  Dim http, clinicUrl
  Call RequireAuthenticatedPatient()
  clinicCheckAttempted = True
  clinicErrorMessage = ""
  clinicBodyDisplay = ""
  clinicStatusCode = ""
  clinicUrl = Request.Form("clinicUrl") & ""
  clinicUrlValue = clinicUrl
  clinicUrlResultDisplay = clinicUrl

  On Error Resume Next
  Set http = Server.CreateObject("MSXML2.ServerXMLHTTP")
  If Err.Number <> 0 Then
    clinicErrorMessage = "ServerXMLHTTP unavailable: " & Err.Description
    clinicErrorDisplay = clinicErrorMessage
    Err.Clear
    Exit Sub
  End If
  ' [VULN: SEC-10] No allowlist — arbitrary URL
  http.open "GET", clinicUrl, False
  If Err.Number = 0 Then
    http.send
  End If
  If Err.Number <> 0 Then
    clinicErrorMessage = Err.Description
    clinicErrorDisplay = clinicErrorMessage
    Err.Clear
    Set http = Nothing
    Exit Sub
  End If
  clinicStatusCode = http.status
  clinicBodyDisplay = http.responseText
  Set http = Nothing
  Err.Clear
  clinicErrorDisplay = clinicErrorMessage
End Sub

Dim conn
Dim pageModeBanner
Dim returnUrl
Dim isLoggedIn
Dim displayEmail
Dim userRoleDisplay
Dim adminPanelVisible
Dim loginMessage
Dim loginEmailValue
Dim loginErrDescription
Dim loginSqlDisplay
Dim authPanelClass
Dim dashboardPanelClass
Dim adminPanelClass
Dim profilePanelClass
Dim reportsPanelClass
Dim diagnosticsPanelClass
Dim claimsPanelClass
Dim clinicStatusPanelClass
Dim profileEmail
Dim profileFullName
Dim profileMedicalNotes
Dim profileSSNLast4
Dim profileUpdateMessage
Dim profileStatusMsg
Dim reportsTableHtml
Dim reportRefValue
Dim watermarkMessage
Dim watermarkResultMarkup
Dim claimParseAttempted
Dim claimXmlValue
Dim claimId
Dim diagnosisCode
Dim claimErrorMessage
Dim claimIdDisplay
Dim diagnosisCodeDisplay
Dim claimErrorDisplay
Dim clinicCheckAttempted
Dim clinicUrlValue
Dim clinicBodyDisplay
Dim clinicUrlResultDisplay
Dim clinicErrorMessage
Dim clinicErrorDisplay
Dim clinicStatusCode

pageModeBanner = "Vulnerable Baseline"
returnUrl = Request.QueryString("returnUrl") & ""
isLoggedIn = False
displayEmail = ""
userRoleDisplay = ""
adminPanelVisible = False
loginMessage = ""
loginEmailValue = ""
loginErrDescription = ""
loginSqlDisplay = ""
profileEmail = ""
profileFullName = ""
profileMedicalNotes = ""
profileSSNLast4 = ""
profileUpdateMessage = ""
profileStatusMsg = Request.QueryString("msg") & ""
reportsTableHtml = ""
reportRefValue = ""
watermarkMessage = ""
watermarkResultMarkup = ""
claimParseAttempted = False
claimXmlValue = ""
claimId = ""
diagnosisCode = ""
claimErrorMessage = ""
claimIdDisplay = ""
diagnosisCodeDisplay = ""
claimErrorDisplay = ""
clinicCheckAttempted = False
clinicUrlValue = ""
clinicBodyDisplay = ""
clinicUrlResultDisplay = ""
clinicErrorMessage = ""
clinicErrorDisplay = ""
clinicStatusCode = ""

If Request.QueryString("action") = "logout" Then
  Session("PatientId") = ""
  Session("Email") = ""
  Session("FullName") = ""
  Response.Cookies("UserRole") = ""
  Response.Cookies("UserRole").Expires = DateAdd("d", -1, Now())
  Response.Redirect PORTAL_SELF
  Response.End
End If

If Request.QueryString("action") = "download" Then
  Call HandleLabDownloadVulnerable()
End If

If UCase(Request.ServerVariables("REQUEST_METHOD")) = "POST" Then
  If Request.Form("form_action") = "login" Then
    Call HandleLoginVulnerable()
  End If
End If

If Session("PatientId") & "" <> "" Then
  isLoggedIn = True
  displayEmail = Session("Email") & ""
  userRoleDisplay = Request.Cookies("UserRole") & ""
End If

If isLoggedIn Then
  If UCase(Request.ServerVariables("REQUEST_METHOD")) = "POST" Then
    If Request.Form("form_action") = "update_profile" Then
      Call HandleProfileUpdateVulnerable()
    Else
      If Request.Form("form_action") = "watermark_report" Then
        Call HandleWatermarkVulnerable()
      Else
        If Request.Form("form_action") = "import_claim_xml" Then
          Call HandleClaimImportVulnerable()
        Else
          If Request.Form("form_action") = "check_clinic_status" Then
            Call HandleClinicStatusVulnerable()
          End If
        End If
      End If
    End If
  End If
  Call LoadProfileVulnerable()
  Call LoadLabReportListVulnerable()
End If

' [VULN: SEC-08] Trusting client-controlled UserRole cookie for authorization UI
adminPanelVisible = False
If Request.Cookies("UserRole") <> "" Then
  If Request.Cookies("UserRole") = "Admin" Then
    adminPanelVisible = True
  End If
End If

authPanelClass = "card"
If isLoggedIn Then
  authPanelClass = "card hidden"
End If

dashboardPanelClass = "card hidden"
If isLoggedIn Then
  dashboardPanelClass = "card"
End If

profilePanelClass = "card hidden"
If isLoggedIn Then
  profilePanelClass = "card"
End If

reportsPanelClass = "card hidden"
If isLoggedIn Then
  reportsPanelClass = "card"
End If

diagnosticsPanelClass = "card hidden"
If isLoggedIn Then
  diagnosticsPanelClass = "card"
End If

claimsPanelClass = "card hidden"
If isLoggedIn Then
  claimsPanelClass = "card"
End If

clinicStatusPanelClass = "card hidden"
If isLoggedIn Then
  clinicStatusPanelClass = "card"
End If

adminPanelClass = "card card--admin hidden"
If adminPanelVisible Then
  adminPanelClass = "card card--admin"
End If
%>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>MedLegacy Patient Portal | Vulnerable</title>
  <style>
    body { margin: 0; font-family: Segoe UI, system-ui, sans-serif; background: #f4f7fb; color: #1a2b3c; }
    .site-header { background: #0d6e6e; color: #fff; padding: 1rem 1.5rem; }
    .site-header h1 { margin: 0; font-size: 1.35rem; font-weight: 600; }
    .site-header p { margin: .25rem 0 0; font-size: .9rem; opacity: .9; }
    .mode-banner { padding: .5rem 1.5rem; font-size: .875rem; font-weight: 600; }
    .banner--vuln { background: #fff3cd; color: #856404; }
    .banner--secure { background: #d1e7dd; color: #0f5132; }
    .container { max-width: 960px; margin: 0 auto; padding: 1.5rem; }
    .card { background: #fff; border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,.08); padding: 1.25rem; margin-bottom: 1rem; }
    .card--admin { border-left: 4px solid #0d6e6e; }
    .hidden { display: none; }
    .form-row { margin-bottom: .75rem; }
    .form-row label { display: block; margin-bottom: .25rem; font-weight: 600; }
    input[type=email], input[type=password] { width: 100%; max-width: 400px; padding: .5rem; border: 1px solid #ccd5de; border-radius: 4px; box-sizing: border-box; }
    .btn-primary { background: #0d6e6e; color: #fff; border: 0; padding: .5rem 1rem; border-radius: 4px; cursor: pointer; }
    .btn-primary:hover { background: #0a5858; }
    .text-muted { color: #5c6b7a; font-size: .9rem; }
    .login-error { background: #e8f4f4; padding: .5rem .75rem; border-radius: 4px; margin-bottom: .75rem; }
    .login-tech-error pre { background: #fff3cd; padding: .5rem; overflow: auto; font-size: .8rem; }
    .dashboard-header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: .5rem; }
    .dashboard-header a { color: #0d6e6e; }
    .profile-notes { border: 1px solid #dde3ea; padding: .75rem; background: #fafbfc; margin-bottom: 1rem; }
    textarea.medical-notes { width: 100%; font-family: inherit; box-sizing: border-box; }
    input[type=email] { width: 100%; max-width: 100%; box-sizing: border-box; }
    .readonly-field { font-weight: 600; }
    .status-banner { padding: .5rem .75rem; border-radius: 4px; background: #e8f4f4; margin-bottom: .75rem; }
    .report-table { width: 100%; border-collapse: collapse; }
    .report-table th, .report-table td { text-align: left; padding: .5rem; border-bottom: 1px solid #dde3ea; }
    .report-table a { color: #0d6e6e; font-weight: 600; }
    #diagnostics-panel .watermark-result { margin-top: .75rem; padding: .75rem; background: #f8f9fa; border-radius: 4px; font-family: Consolas, monospace; font-size: .9rem; }
    #diagnostics-panel input#reportRef { width: 100%; max-width: 320px; box-sizing: border-box; }
    textarea.claim-xml-input { width: 100%; font-family: Consolas, monospace; font-size: .85rem; box-sizing: border-box; }
    .claim-dl dt { font-weight: 600; margin-top: .5rem; }
    .claim-dl dd { margin-left: 0; }
    .claim-error { color: #842029; }
    input.clinic-url-input { width: 100%; box-sizing: border-box; }
    pre.clinic-response-body { max-height: 240px; overflow: auto; background: #f8f9fa; padding: .75rem; }
    .clinic-error { color: #842029; }
    .site-footer { text-align: center; padding: 1.5rem; font-size: .8rem; color: #5c6b7a; }
  </style>
</head>
<body>
  <header class="site-header">
    <h1>MedLegacy Patient Portal</h1>
    <p>Healthcare records access (educational lab)</p>
  </header>
  <div class="mode-banner banner--vuln"><%= Server.HTMLEncode(pageModeBanner & "") %></div>
  <main class="container">
    <section id="auth-panel" class="<%= authPanelClass %>">
      <h2>Sign in</h2>
      <% If loginMessage <> "" Then %>
      <div class="login-error"><%= Server.HTMLEncode(loginMessage & "") %></div>
      <% End If %>
      <% If loginErrDescription <> "" Then %>
      <div class="login-tech-error">
        <pre><%= Server.HTMLEncode(loginErrDescription & "") %></pre>
        <% If loginSqlDisplay <> "" Then %>
        <pre>SQL: <%= Server.HTMLEncode(loginSqlDisplay & "") %></pre>
        <% End If %>
      </div>
      <% End If %>
      <p class="text-muted">Lab: MD5 password check. Try Alice or Bob with <code>Password123!</code> (see README).</p>
      <form method="post" action="<%= PORTAL_SELF %>" id="login-form">
        <input type="hidden" name="form_action" value="login" />
        <input type="hidden" name="returnUrl" value="<%= Server.HTMLEncode(returnUrl & "") %>" />
        <div class="form-row">
          <label for="email">Email</label>
          <input type="email" id="email" name="email" value="<%= Server.HTMLEncode(loginEmailValue & "") %>" required autocomplete="username" />
        </div>
        <div class="form-row">
          <label for="password">Password</label>
          <input type="password" id="password" name="password" required autocomplete="current-password" />
        </div>
        <button type="submit" class="btn-primary">Sign in</button>
      </form>
    </section>
    <section id="dashboard-panel" class="<%= dashboardPanelClass %>">
      <div class="dashboard-header">
        <h2>Welcome, <%= Server.HTMLEncode(displayEmail & "") %></h2>
        <a href="<%= PORTAL_SELF %>?action=logout">Sign out</a>
      </div>
      <p class="text-muted">Role: <%= Server.HTMLEncode(userRoleDisplay & "") %></p>
    </section>
    <section id="profile-panel" class="<%= profilePanelClass %>">
      <h3>My profile &amp; medical notes</h3>
      <% If profileStatusMsg <> "" Then %>
      <% ' [VULN: SEC-02] Unencoded QueryString msg — reflected XSS %>
      <div class="status-banner"><%= profileStatusMsg %></div>
      <% End If %>
      <% If profileUpdateMessage <> "" Then %>
      <div class="status-banner"><%= profileUpdateMessage %></div>
      <% End If %>
      <p><strong>Name:</strong>
        <% ' [VULN: SEC-02] Raw FullName / MedicalNotes / form values %>
        <%= profileFullName %>
      </p>
      <div class="profile-notes"><%= profileMedicalNotes %></div>
      <form method="post" action="<%= PORTAL_SELF %>" id="profile-form">
        <input type="hidden" name="form_action" value="update_profile" />
        <% ' [VULN: SEC-05] No csrf_token field %>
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
    </section>
    <section id="reports-panel" class="<%= reportsPanelClass %>">
      <h3>Lab reports</h3>
      <p class="text-muted">Try changing <code>reportId</code> or <code>file</code> in the download URL (IDOR / path traversal lab).</p>
      <table class="report-table">
        <thead><tr><th>ID</th><th>Title</th><th>Patient</th><th></th></tr></thead>
        <tbody>
          <%= reportsTableHtml %>
        </tbody>
      </table>
    </section>
    <section id="diagnostics-panel" class="<%= diagnosticsPanelClass %>">
      <h3>Report watermark &amp; diagnostics</h3>
      <p class="text-muted">Enter a report reference code to queue watermarking for print/audit.</p>
      <form method="post" action="<%= PORTAL_SELF %>" id="watermark-form">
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
    <section id="claims-panel" class="<%= claimsPanelClass %>">
      <h3>Insurance claim XML importer</h3>
      <p class="text-muted">Paste a claim XML fragment to extract Claim ID and diagnosis code.</p>
      <form method="post" action="<%= PORTAL_SELF %>" id="claim-xml-form">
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
    <section id="clinic-status-panel" class="<%= clinicStatusPanelClass %>">
      <h3>Partner clinic status</h3>
      <p class="text-muted">Check health of an approved partner clinic endpoint.</p>
      <form method="post" action="<%= PORTAL_SELF %>" id="clinic-status-form">
        <input type="hidden" name="form_action" value="check_clinic_status" />
        <div class="form-row">
          <label for="clinicUrl">Clinic health-check URL</label>
          <input type="url" id="clinicUrl" name="clinicUrl" class="clinic-url-input"
                 placeholder="https://partner.example/health" value="<%= clinicUrlValue %>" />
        </div>
        <p class="text-muted">SSRF lab: try <code>http://127.0.0.1/</code> or metadata IPs (see README).</p>
        <button type="submit" class="btn-primary">Check status</button>
      </form>
      <% If clinicCheckAttempted Then %>
      <div class="clinic-status-result">
        <h4>Response</h4>
        <p><strong>Target:</strong> <%= clinicUrlResultDisplay %></p>
        <% If clinicStatusCode & "" <> "" Then %>
        <p><strong>HTTP status:</strong> <%= clinicStatusCode %></p>
        <% End If %>
        <pre class="clinic-response-body"><%= clinicBodyDisplay %></pre>
        <% If clinicErrorMessage <> "" Then %>
        <p class="clinic-error"><%= clinicErrorDisplay %></p>
        <% End If %>
      </div>
      <% End If %>
    </section>
    <section id="admin-panel" class="<%= adminPanelClass %>">
      <h3>Administrator Tools</h3>
      <p class="text-muted">Admin UI visible when <code>UserRole=Admin</code> cookie is set (SEC-08 lab).</p>
    </section>
  </main>
  <footer class="site-footer">
    MedLegacy Lab &mdash; for security training only
  </footer>
</body>
</html>