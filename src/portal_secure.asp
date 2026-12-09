<% Option Explicit %>
<%
' MedLegacy Patient Portal - Remediated secure (US-01..07: auth, profile, reports, watermark, XML, clinic)

Const DB_SERVER   = "localhost\SQLEXPRESS"
Const DB_NAME     = "MedLegacyDB"
Const DB_USE_WINDOWS_AUTH = False
Const DB_UID      = "MedLegacyApp"
Const DB_PWD      = "ChangeMe_LabOnly123!"

Const PORTAL_SELF = "portal_secure.asp"

' [FIX: SEC-10] Exact allowlisted partner clinic health URLs (HTTPS only)
Const CLINIC_ALLOW_1 = "https://partner-a.medlegacy.local/health"
Const CLINIC_ALLOW_2 = "https://partner-b.medlegacy.local/status"
Const CLINIC_ALLOW_3 = "https://httpbin.org/get"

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

Function ComputeSha256HexSql(conn, plainText)
  Dim cmd, rs, h
  h = ""
  Set cmd = Server.CreateObject("ADODB.Command")
  Set cmd.ActiveConnection = conn
  cmd.CommandType = 1
  cmd.CommandText = "SELECT LOWER(CONVERT(VARCHAR(64), HASHBYTES('SHA2_256', ?), 2)) AS h"
  cmd.Parameters.Append cmd.CreateParameter("@p", 200, 1, 8000, plainText)
  On Error Resume Next
  Set rs = cmd.Execute()
  If Err.Number = 0 Then
    If Not rs Is Nothing Then
      If Not rs.EOF Then
        h = rs("h") & ""
      End If
      rs.Close
      Set rs = Nothing
    End If
  End If
  Err.Clear
  Set cmd = Nothing
  ComputeSha256HexSql = h
End Function

Function VerifySaltedPassword(conn, storedHash, plainPassword)
  Dim stored, pos, salt, expectedHex, computed
  stored = storedHash & ""
  VerifySaltedPassword = False
  pos = InStr(stored, ":")
  If pos < 2 Then
  ' [FIX: SEC-09] Legacy MD5-only hashes not accepted on secure portal
    Exit Function
  End If
  salt = Left(stored, pos - 1)
  expectedHex = Mid(stored, pos + 1)
  computed = ComputeSha256HexSql(conn, salt & plainPassword)
  If computed <> "" Then
    If LCase(computed) = LCase(expectedHex) Then
      VerifySaltedPassword = True
    End If
  End If
End Function

Sub SafeLocalRedirect(url)
  Dim target
  target = url & ""
  If target = "" Then
    target = PORTAL_SELF & "?view=dashboard"
  Else
    If Left(target, 1) = "/" Then
      If Left(target, 2) = "//" Then
        target = PORTAL_SELF & "?view=dashboard"
      End If
    Else
      target = PORTAL_SELF & "?view=dashboard"
    End If
  End If
  ' [FIX: SEC-10] Only local relative paths allowed; [FIX: SEC-04] End after redirect
  Response.Redirect target
  Response.End
End Sub

Sub HandleLoginSecure()
  Dim email, password, cmd, rs, loginOk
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

  Set conn = GetDbConnection()
  If conn Is Nothing Then
    ' [FIX: SEC-09] Generic message — no technical leak
    loginMessage = "Unable to sign in. Please try again later."
    Exit Sub
  End If

  Set cmd = Server.CreateObject("ADODB.Command")
  Set cmd.ActiveConnection = conn
  cmd.CommandType = 1
  ' [FIX: SEC-01] Parameterized email lookup
  cmd.CommandText = "SELECT PatientId, Email, PasswordHash, FullName, Role " & _
                    "FROM dbo.Patients WHERE Email = ?"
  cmd.Parameters.Append cmd.CreateParameter("@Email", 200, 1, 150, email)

  On Error Resume Next
  Set rs = cmd.Execute()
  If Err.Number <> 0 Then
    loginMessage = "Unable to sign in. Please try again later."
    Err.Clear
    Set cmd = Nothing
    Call CloseDbConnection(conn)
    Exit Sub
  End If
  Err.Clear

  If Not rs Is Nothing Then
    If Not rs.EOF Then
      If VerifySaltedPassword(conn, rs("PasswordHash") & "", password) Then
        loginOk = True
        Session("PatientId") = rs("PatientId")
        Session("Email") = rs("Email") & ""
        Session("FullName") = rs("FullName") & ""
        Session("UserRole") = rs("Role") & ""
        ' [FIX: SEC-08] Role only in Session — do not set UserRole cookie for auth
      Else
        loginMessage = "Invalid email or password."
      End If
    Else
      loginMessage = "Invalid email or password."
    End If
    On Error Resume Next
    rs.Close
    Set rs = Nothing
    Err.Clear
  End If
  Set cmd = Nothing
  Call CloseDbConnection(conn)

  If loginOk Then
    Call SafeLocalRedirect(returnUrl)
  End If
End Sub

Sub RequireAuthenticatedPatient()
  Dim pid
  pid = Session("PatientId") & ""
  If pid = "" Then
    Response.Redirect PORTAL_SELF
    Response.End
  End If
End Sub

Function GenerateCsrfToken()
  Dim i, token, n
  Randomize
  token = ""
  For i = 1 To 32
    n = Int(Rnd() * 16)
    token = token & Hex(n)
  Next
  GenerateCsrfToken = LCase(token)
End Function

Sub EnsureCsrfToken()
  Dim token
  token = Session("CsrfToken") & ""
  If token = "" Then
    Session("CsrfToken") = GenerateCsrfToken()
  End If
End Sub

Function ValidateCsrfToken()
  Dim posted, expected
  posted = Request.Form("csrf_token") & ""
  expected = Session("CsrfToken") & ""
  ValidateCsrfToken = False
  If expected = "" Then
    Exit Function
  End If
  If posted = "" Then
    Exit Function
  End If
  If posted = expected Then
    ValidateCsrfToken = True
  End If
End Function

Sub LoadProfileSecure()
  Dim localConn, cmd, rs, pid
  Call RequireAuthenticatedPatient()
  pid = Session("PatientId") & ""
  If pid = "" Then
    Exit Sub
  End If
  Set localConn = GetDbConnection()
  If localConn Is Nothing Then
    profileUpdateMessage = "Unable to load profile."
    Exit Sub
  End If
  Set cmd = Server.CreateObject("ADODB.Command")
  Set cmd.ActiveConnection = localConn
  cmd.CommandType = 1
  ' [FIX: SEC-04] Scope profile query to Session PatientId
  cmd.CommandText = "SELECT Email, FullName, MedicalNotes, SSNLast4 FROM dbo.Patients WHERE PatientId = ?"
  cmd.Parameters.Append cmd.CreateParameter("@PatientId", 3, 1, , CLng(pid))
  On Error Resume Next
  Set rs = cmd.Execute()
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
  Set cmd = Nothing
  Call CloseDbConnection(localConn)
End Sub

Sub HandleProfileUpdateSecure()
  Dim localConn, cmd, pid, newEmail, newNotes
  Call RequireAuthenticatedPatient()
  ' [FIX: SEC-05]
  If ValidateCsrfToken() = False Then
    profileUpdateMessage = "Invalid or expired form submission."
    Exit Sub
  End If
  pid = Session("PatientId") & ""
  If pid = "" Then
    Exit Sub
  End If
  newEmail = Request.Form("email") & ""
  newNotes = Request.Form("medical_notes") & ""
  Set localConn = GetDbConnection()
  If localConn Is Nothing Then
    profileUpdateMessage = "Unable to save profile."
    Exit Sub
  End If
  Set cmd = Server.CreateObject("ADODB.Command")
  Set cmd.ActiveConnection = localConn
  cmd.CommandType = 1
  ' [FIX: SEC-04] Parameterized UPDATE scoped to Session PatientId
  cmd.CommandText = "UPDATE dbo.Patients SET Email = ?, MedicalNotes = ? WHERE PatientId = ?"
  cmd.Parameters.Append cmd.CreateParameter("@Email", 200, 1, 150, newEmail)
  cmd.Parameters.Append cmd.CreateParameter("@MedicalNotes", 203, 1, -1, newNotes)
  cmd.Parameters.Append cmd.CreateParameter("@PatientId", 3, 1, , CLng(pid))
  On Error Resume Next
  cmd.Execute
  If Err.Number <> 0 Then
    profileUpdateMessage = "Unable to save profile."
    Err.Clear
    Set cmd = Nothing
    Call CloseDbConnection(localConn)
    Exit Sub
  End If
  Err.Clear
  Set cmd = Nothing
  Call CloseDbConnection(localConn)
  Session("Email") = newEmail
  Response.Redirect PORTAL_SELF & "?msg=Profile+updated"
  Response.End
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

Function IsAllowedReportExtension(fileName)
  Dim fsoLocal, ext
  IsAllowedReportExtension = False
  Set fsoLocal = Server.CreateObject("Scripting.FileSystemObject")
  ext = LCase(fsoLocal.GetExtensionName(fileName & ""))
  Set fsoLocal = Nothing
  If ext = "txt" Then
    IsAllowedReportExtension = True
  Else
    If ext = "pdf" Then
      IsAllowedReportExtension = True
    End If
  End If
End Function

Sub HandleLabDownloadSecure()
  Dim fso, fullPath, reportIdRaw, reportId, pid, localConn, cmd, rs, rawFileName, safeFile, reportsPath
  Call RequireAuthenticatedPatient()
  pid = Session("PatientId") & ""
  reportIdRaw = Request.QueryString("reportId") & ""
  If IsNumeric(reportIdRaw) = False Then
    Response.Status = "400 Bad Request"
    Response.Write "Invalid report id."
    Response.End
  End If
  reportId = CLng(reportIdRaw)
  Set localConn = GetDbConnection()
  If localConn Is Nothing Then
    Response.Status = "500 Internal Server Error"
    Response.Write "Unable to download report."
    Response.End
  End If
  Set cmd = Server.CreateObject("ADODB.Command")
  Set cmd.ActiveConnection = localConn
  cmd.CommandType = 1
  ' [FIX: SEC-04] Report must belong to Session PatientId
  cmd.CommandText = "SELECT FileName, Title FROM dbo.LabReports WHERE ReportId = ? AND PatientId = ?"
  cmd.Parameters.Append cmd.CreateParameter("@ReportId", 3, 1, , reportId)
  cmd.Parameters.Append cmd.CreateParameter("@PatientId", 3, 1, , CLng(pid))
  On Error Resume Next
  Set rs = cmd.Execute()
  rawFileName = ""
  If Err.Number = 0 Then
    If Not rs Is Nothing Then
      If Not rs.EOF Then
        rawFileName = rs("FileName") & ""
      End If
      rs.Close
      Set rs = Nothing
    End If
  End If
  Err.Clear
  Set cmd = Nothing
  Call CloseDbConnection(localConn)
  If rawFileName = "" Then
    Response.Status = "404 Not Found"
    Response.Write "Report not found."
    Response.End
  End If
  Set fso = Server.CreateObject("Scripting.FileSystemObject")
  ' [FIX: SEC-03] Filename from DB only; strip path; allowlist extension
  safeFile = fso.GetFileName(rawFileName)
  If IsAllowedReportExtension(safeFile) Then
    reportsPath = Server.MapPath("reports")
    fullPath = fso.BuildPath(reportsPath, safeFile)
    If fso.FileExists(fullPath) Then
      Call WriteTextFileToResponse(fso, fullPath)
    End If
  End If
  Set fso = Nothing
  Response.Status = "404 Not Found"
  Response.Write "File not found."
  Response.End
End Sub

Sub LoadLabReportListSecure()
  Dim localConn, cmd, rs, pid, rowsHtml
  Call RequireAuthenticatedPatient()
  reportsTableHtml = ""
  rowsHtml = ""
  pid = Session("PatientId") & ""
  Set localConn = GetDbConnection()
  If localConn Is Nothing Then
    reportsTableHtml = "<tr><td colspan=""3"">Unable to load reports.</td></tr>"
    Exit Sub
  End If
  Set cmd = Server.CreateObject("ADODB.Command")
  Set cmd.ActiveConnection = localConn
  cmd.CommandType = 1
  ' [FIX: SEC-04] List scoped to Session PatientId
  cmd.CommandText = "SELECT ReportId, Title, FileName, CreatedAt FROM dbo.LabReports WHERE PatientId = ? ORDER BY CreatedAt DESC"
  cmd.Parameters.Append cmd.CreateParameter("@PatientId", 3, 1, , CLng(pid))
  On Error Resume Next
  Set rs = cmd.Execute()
  If Err.Number = 0 Then
    If Not rs Is Nothing Then
      Do While Not rs.EOF
        rowsHtml = rowsHtml & "<tr>"
        rowsHtml = rowsHtml & "<td>" & Server.HTMLEncode(rs("ReportId") & "") & "</td>"
        rowsHtml = rowsHtml & "<td>" & Server.HTMLEncode(rs("Title") & "") & "</td>"
        rowsHtml = rowsHtml & "<td><a href=""" & PORTAL_SELF & "?action=download&amp;reportId=" & _
                   Server.HTMLEncode(rs("ReportId") & "") & """>Download</a></td>"
        rowsHtml = rowsHtml & "</tr>"
        rs.MoveNext
      Loop
      rs.Close
      Set rs = Nothing
    End If
  End If
  Err.Clear
  Set cmd = Nothing
  Call CloseDbConnection(localConn)
  If rowsHtml = "" Then
    rowsHtml = "<tr><td colspan=""3"">No reports found.</td></tr>"
  End If
  reportsTableHtml = rowsHtml
End Sub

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

Sub HandleWatermarkSecure()
  Dim reportRef, fso, auditPath, ts, stamp
  Call RequireAuthenticatedPatient()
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

Sub HandleClaimImportSecure()
  Dim xmlDoc, xmlPayload, claimIdNode, diagNode
  Call RequireAuthenticatedPatient()
  claimParseAttempted = True
  claimId = ""
  diagnosisCode = ""
  claimErrorMessage = ""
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
      If claimIdNode.text <> "" Then
        claimId = claimIdNode.text & ""
      End If
    End If
    Set diagNode = xmlDoc.selectSingleNode("//DiagnosisCode")
    If Not diagNode Is Nothing Then
      If diagNode.text <> "" Then
        diagnosisCode = diagNode.text & ""
      End If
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

Sub HandleClinicStatusSecure()
  Dim http, clinicUrl, body
  Call RequireAuthenticatedPatient()
  clinicCheckAttempted = True
  clinicErrorMessage = ""
  clinicErrorDisplay = ""
  clinicBodyDisplay = ""
  clinicStatusCode = ""
  clinicUrl = Trim(Request.Form("clinicUrl") & "")
  clinicUrlValue = Server.HTMLEncode(clinicUrl)
  clinicUrlResultDisplay = Server.HTMLEncode(clinicUrl)

  ' [FIX: SEC-10] Exact allowlist gate before outbound HTTP
  If IsAllowlistedClinicUrl(clinicUrl) Then
    On Error Resume Next
    Set http = Server.CreateObject("MSXML2.ServerXMLHTTP")
    If Err.Number <> 0 Then
      clinicErrorMessage = "ServerXMLHTTP unavailable."
      clinicErrorDisplay = Server.HTMLEncode(clinicErrorMessage & "")
      Err.Clear
      Exit Sub
    End If
    http.open "GET", clinicUrl, False
    http.setTimeouts 5000, 5000, 10000, 10000
    If Err.Number = 0 Then
      http.send
    End If
    If Err.Number <> 0 Then
      clinicErrorMessage = "Partner endpoint request failed."
      clinicErrorDisplay = Server.HTMLEncode(clinicErrorMessage & "")
      Err.Clear
      Set http = Nothing
      Exit Sub
    End If
    body = http.responseText & ""
    clinicBodyDisplay = Server.HTMLEncode(body)
    clinicStatusCode = http.status
    Set http = Nothing
    Err.Clear
  Else
    clinicErrorMessage = "URL is not an approved partner clinic endpoint."
    clinicErrorDisplay = Server.HTMLEncode(clinicErrorMessage & "")
  End If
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

pageModeBanner = "Remediated Secure"
returnUrl = Request.QueryString("returnUrl") & ""
isLoggedIn = False
displayEmail = ""
userRoleDisplay = ""
adminPanelVisible = False
loginMessage = ""
loginEmailValue = ""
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
  Session.Abandon
  Response.Redirect PORTAL_SELF
  Response.End
End If

If Request.QueryString("action") = "download" Then
  Call HandleLabDownloadSecure()
End If

' [FIX: SEC-09] Session cookie flags documented in web.config / Docs/Guide/setup.md
If UCase(Request.ServerVariables("REQUEST_METHOD")) = "POST" Then
  If Request.Form("form_action") = "login" Then
    Call HandleLoginSecure()
  End If
End If

If Session("PatientId") & "" <> "" Then
  isLoggedIn = True
  displayEmail = Session("Email") & ""
  userRoleDisplay = Session("UserRole") & ""
End If

If isLoggedIn Then
  Call EnsureCsrfToken()
  If UCase(Request.ServerVariables("REQUEST_METHOD")) = "POST" Then
    If Request.Form("form_action") = "update_profile" Then
      Call HandleProfileUpdateSecure()
    Else
      If Request.Form("form_action") = "watermark_report" Then
        Call HandleWatermarkSecure()
      Else
        If Request.Form("form_action") = "import_claim_xml" Then
          Call HandleClaimImportSecure()
        Else
          If Request.Form("form_action") = "check_clinic_status" Then
            Call HandleClinicStatusSecure()
          End If
        End If
      End If
    End If
  End If
  Call LoadProfileSecure()
  Call LoadLabReportListSecure()
End If

' [FIX: SEC-08] Server-side Session role only — ignore Request.Cookies("UserRole")
adminPanelVisible = False
If isLoggedIn Then
  If Session("UserRole") <> "" Then
    If Session("UserRole") = "Admin" Then
      adminPanelVisible = True
    End If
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
If isLoggedIn Then
  If adminPanelVisible Then
    adminPanelClass = "card card--admin"
  End If
End If
%>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>MedLegacy Patient Portal | Secure</title>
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
  <div class="mode-banner banner--secure"><%= Server.HTMLEncode(pageModeBanner & "") %></div>
  <main class="container">
    <section id="auth-panel" class="<%= authPanelClass %>">
      <h2>Sign in</h2>
      <% If loginMessage <> "" Then %>
      <div class="login-error"><%= Server.HTMLEncode(loginMessage & "") %></div>
      <% End If %>
      <p class="text-muted">Secure portal: salted SHA-256 only. Use <code>dr.claire@medlegacy.local</code> / <code>Password123!</code>.</p>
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
      <div class="status-banner"><%= Server.HTMLEncode(profileStatusMsg & "") %></div>
      <% End If %>
      <% If profileUpdateMessage <> "" Then %>
      <div class="status-banner"><%= Server.HTMLEncode(profileUpdateMessage & "") %></div>
      <% End If %>
      <p><strong>Name:</strong>
        <% ' [FIX: SEC-02] Encode all dynamic profile fields %>
        <%= Server.HTMLEncode(profileFullName & "") %>
      </p>
      <div class="profile-notes"><%= Server.HTMLEncode(profileMedicalNotes & "") %></div>
      <form method="post" action="<%= PORTAL_SELF %>" id="profile-form">
        <input type="hidden" name="form_action" value="update_profile" />
        <input type="hidden" name="csrf_token" value="<%= Server.HTMLEncode(Session("CsrfToken") & "") %>" />
        <div class="form-row">
          <label for="profile-email">Email</label>
          <input type="email" id="profile-email" name="email" value="<%= Server.HTMLEncode(profileEmail & "") %>" required />
        </div>
        <div class="form-row">
          <label for="medical_notes">Medical notes</label>
          <textarea id="medical_notes" name="medical_notes" class="medical-notes" rows="8"><%= Server.HTMLEncode(profileMedicalNotes & "") %></textarea>
        </div>
        <div class="form-row">
          <label>SSN (last 4)</label>
          <span class="readonly-field"><%= Server.HTMLEncode(profileSSNLast4 & "") %></span>
        </div>
        <button type="submit" class="btn-primary">Save profile</button>
      </form>
    </section>
    <section id="reports-panel" class="<%= reportsPanelClass %>">
      <h3>Lab reports</h3>
      <p class="text-muted">Downloads use report id only; ownership is checked server-side.</p>
      <table class="report-table">
        <thead><tr><th>ID</th><th>Title</th><th></th></tr></thead>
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
          <input type="url" id="clinicUrl" name="clinicUrl" class="clinic-url-input" list="clinic-suggestions"
                 placeholder="https://partner.example/health" value="<%= clinicUrlValue %>" />
          <datalist id="clinic-suggestions">
            <option value="<%= Server.HTMLEncode(CLINIC_ALLOW_1) %>"></option>
            <option value="<%= Server.HTMLEncode(CLINIC_ALLOW_2) %>"></option>
            <option value="<%= Server.HTMLEncode(CLINIC_ALLOW_3) %>"></option>
          </datalist>
        </div>
        <p class="text-muted small">Partner shortcuts (secure build): use allowlisted URLs only.</p>
        <button type="submit" class="btn-primary">Check status</button>
      </form>
      <% If clinicCheckAttempted Then %>
      <div class="clinic-status-result">
        <h4>Response</h4>
        <p><strong>Target:</strong> <%= clinicUrlResultDisplay %></p>
        <% If clinicStatusCode & "" <> "" Then %>
        <p><strong>HTTP status:</strong> <%= Server.HTMLEncode(clinicStatusCode & "") %></p>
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
      <p class="text-muted">Visible when logged in as Admin (session role).</p>
    </section>
  </main>
  <footer class="site-footer">
    MedLegacy Lab &mdash; for security training only
  </footer>
</body>
</html>