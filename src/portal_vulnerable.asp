<% Option Explicit %>
<%
' MedLegacy Patient Portal - Vulnerable baseline shell (US-01)

Const DB_PROVIDER = "SQLOLEDB"
Const DB_SERVER   = "localhost\SQLEXPRESS"
Const DB_NAME     = "MedLegacyDB"
Const DB_USE_WINDOWS_AUTH = True
Const DB_UID      = ""
Const DB_PWD      = ""

Const PORTAL_SELF = "portal_vulnerable.asp"

Function BuildConnectionString()
  Dim connStr
  If DB_USE_WINDOWS_AUTH Then
    connStr = "Provider=" & DB_PROVIDER & ";Data Source=" & DB_SERVER & _
              ";Initial Catalog=" & DB_NAME & ";Integrated Security=SSPI;"
  Else
    connStr = "Provider=" & DB_PROVIDER & ";Data Source=" & DB_SERVER & _
              ";Initial Catalog=" & DB_NAME & ";User ID=" & DB_UID & _
              ";Password=" & DB_PWD & ";"
  End If
  BuildConnectionString = connStr
End Function

Function GetDbConnection()
  Dim conn, connStr
  Set conn = Server.CreateObject("ADODB.Connection")
  connStr = BuildConnectionString()
  On Error Resume Next
  conn.Open connStr
  If Err.Number <> 0 Then
    Set GetDbConnection = Nothing
    Set conn = Nothing
  Else
    Set GetDbConnection = conn
  End If
  On Error GoTo 0
End Function

Sub CloseDbConnection(conn)
  If Not conn Is Nothing Then
    If conn.State = 1 Then
      conn.Close
    End If
    Set conn = Nothing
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
Dim authPanelClass
Dim dashboardPanelClass
Dim adminPanelClass

pageModeBanner = "Vulnerable Baseline"
returnUrl = Request.QueryString("returnUrl") & ""
isLoggedIn = False
displayEmail = ""
userRoleDisplay = ""
adminPanelVisible = False
loginMessage = ""

If Request.QueryString("action") = "logout" Then
  Response.Redirect PORTAL_SELF
  Response.End
End If

If UCase(Request.ServerVariables("REQUEST_METHOD")) = "POST" Then
  If Request.Form("form_action") = "login" Then
    loginMessage = "Login handler implemented in US-02."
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
      <form method="post" action="<%= PORTAL_SELF %>" id="login-form">
        <input type="hidden" name="form_action" value="login" />
        <input type="hidden" name="returnUrl" value="<%= Server.HTMLEncode(returnUrl & "") %>" />
        <div class="form-row">
          <label for="email">Email</label>
          <input type="email" id="email" name="email" required autocomplete="username" />
        </div>
        <div class="form-row">
          <label for="password">Password</label>
          <input type="password" id="password" name="password" required autocomplete="current-password" />
        </div>
        <button type="submit" class="btn-primary">Sign in</button>
      </form>
    </section>
    <section id="dashboard-panel" class="<%= dashboardPanelClass %>">
      <h2>Welcome, <%= Server.HTMLEncode(displayEmail & "") %></h2>
      <p class="text-muted">Role: <%= Server.HTMLEncode(userRoleDisplay & "") %></p>
    </section>
    <section id="admin-panel" class="<%= adminPanelClass %>">
      <h3>Administrator Tools</h3>
      <p class="text-muted">Reserved for EPIC-01 US-02 role checks.</p>
    </section>
  </main>
  <footer class="site-footer">
    MedLegacy Lab &mdash; for security training only
  </footer>
</body>
</html>