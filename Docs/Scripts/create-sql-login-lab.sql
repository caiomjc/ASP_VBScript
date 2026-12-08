-- ============================================================================
-- SQL login for the lab portals (recommended when IIS Windows auth is painful)
-- Run in SSMS as sysadmin AFTER setup.sql
--
-- REQUIRED: SQL Server must allow SQL authentication (Mixed Mode):
--   1. This script sets LoginMode = 2
--   2. You MUST restart the SQL Server (SQLEXPRESS) Windows service
--   3. Portal .asp files should use:
--        DB_USE_WINDOWS_AUTH = False
--        DB_UID = "MedLegacyApp"
--        DB_PWD = "ChangeMe_LabOnly123!"
-- ============================================================================

USE [master];
GO

-- Enable Mixed Mode (takes effect only after SQL Server service restart)
EXEC xp_instance_regwrite
    N'HKEY_LOCAL_MACHINE',
    N'Software\Microsoft\MSSQLServer\MSSQLServer',
    N'LoginMode',
    REG_DWORD,
    2;
GO

IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'MedLegacyApp')
BEGIN
    CREATE LOGIN [MedLegacyApp] WITH PASSWORD = N'ChangeMe_LabOnly123!', CHECK_POLICY = OFF;
END
ELSE
BEGIN
    ALTER LOGIN [MedLegacyApp] WITH PASSWORD = N'ChangeMe_LabOnly123!';
    ALTER LOGIN [MedLegacyApp] ENABLE;
END
GO

USE [MedLegacyDB];
GO

IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'MedLegacyApp')
BEGIN
    CREATE USER [MedLegacyApp] FOR LOGIN [MedLegacyApp];
END
GO

ALTER ROLE db_datareader ADD MEMBER [MedLegacyApp];
ALTER ROLE db_datawriter ADD MEMBER [MedLegacyApp];
GO

PRINT 'Next: restart Windows service MSSQL$SQLEXPRESS, then login with Alice on portal_vulnerable.asp';
GO