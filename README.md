# Classic ASP + VBScript Vulnerability Lab

> ⚠️ **DISCLAIMER: FOR EDUCATIONAL AND TESTING PURPOSES ONLY**
> 
> This repository contains **intentionally vulnerable code** created strictly for security testing, learning, and vulnerability research in Classic ASP (VBScript) environments. **Do not deploy this code in a production environment.** The author is not responsible for any misuse of the information or code provided here.

## 📋 About the Project

This is a sandbox project designed to test, demonstrate, and understand common web security flaws in legacy Classic ASP applications (such as SQL Injection, Cross-Site Scripting (XSS), Insecure Direct Object References, etc.).

## 🛠️ Tech Stack

* **Backend:** Classic ASP (VBScript)
* **Web Server:** Microsoft IIS (Internet Information Services)
* **Database:** Microsoft SQL Server Express

## 🚀 Local Setup

1. Clone this repository to your local machine:
   ```bash
   git clone https://github.com
   ```
2. Open **IIS Manager** and create a new Website or Virtual Directory pointing to the project folder.
3. Ensure **ASP** is enabled in your Windows Features (`Turn Windows features on or off` -> `Internet Information Services` -> `World Wide Web Services` -> `Application Development Features` -> `ASP`).
4. Set up a local test database in **SQL Server Express** and configure your connection string using dummy credentials (do not commit real passwords):
   ```vbscript
   ' Example connection string for SQL Server Express
   strConn = "Provider=SQLOLEDB;Data Source=localhost\SQLEXPRESS;Initial Catalog=TestLabDB;User Id=test_user;Password=DummyPassword123;"
   ```
5. Access the project via `http://localhost/your-project-name`.

## 📝 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
