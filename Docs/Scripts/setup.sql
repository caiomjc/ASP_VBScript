-- ============================================================================
-- MedLegacy Patient Portal - Database Setup Script
-- Target: SQL Server Express 2025
-- Description: Creates database schema and realistic seed data for SEC-01..10
-- ============================================================================

USE master;
GO

-- 1. Create Database (if it does not exist)
IF NOT EXISTS (SELECT name FROM sys.databases WHERE name = N'MedLegacyDB')
BEGIN
    CREATE DATABASE [MedLegacyDB];
END
GO

USE [MedLegacyDB];
GO

-- 2. Drop existing tables in reverse dependency order for clean re-runs
IF OBJECT_ID(N'dbo.LabReports', N'U') IS NOT NULL
    DROP TABLE dbo.LabReports;
GO

IF OBJECT_ID(N'dbo.Patients', N'U') IS NOT NULL
    DROP TABLE dbo.Patients;
GO

-- 3. Create Patients Table (Section 3.3)
CREATE TABLE dbo.Patients (
    PatientId     INT PRIMARY KEY IDENTITY(1,1),
    Email         VARCHAR(150) UNIQUE NOT NULL,
    PasswordHash  VARCHAR(256) NOT NULL, -- Supports both legacy MD5 (32 chars) and salted SHA-256
    FullName      NVARCHAR(150) NOT NULL,
    Role          VARCHAR(20) NOT NULL DEFAULT 'Patient',
    MedicalNotes  NVARCHAR(MAX) NULL,
    SSNLast4      CHAR(4) NOT NULL
);
GO

-- 4. Create LabReports Table (Section 3.3)
CREATE TABLE dbo.LabReports (
    ReportId   INT PRIMARY KEY IDENTITY(101,1),
    PatientId  INT NOT NULL,
    Title      NVARCHAR(150) NOT NULL,
    FileName   VARCHAR(100) NOT NULL,
    CreatedAt  DATETIME DEFAULT GETDATE(),
    CONSTRAINT FK_LabReports_Patients FOREIGN KEY (PatientId)
        REFERENCES dbo.Patients(PatientId)
        ON DELETE CASCADE
);
GO

-- 5. Seed Data: Patients
-- Note on Credentials for Testing:
--   * Alice & Bob use weak MD5 hashes (Vulnerable Flow - SEC-09)
--     Plaintext password for both: "Password123!"
--     MD5("Password123!") = "2c103f2c4ed1e59c0b4e2e01821770fa"
--   * Admin / Secure User uses Salted SHA-256 format: "<salt>:<sha256_hex>" (Secure Flow - SEC-09)
--     Plaintext password: "Password123!" | Salt: "MedSalt2025"
--     Hash = HASHBYTES('SHA2_256', 'MedSalt2025' + 'Password123!') as lowercase hex

SET IDENTITY_INSERT dbo.Patients ON;

INSERT INTO dbo.Patients (PatientId, Email, PasswordHash, FullName, Role, MedicalNotes, SSNLast4)
VALUES
(
    1,
    'alice.johnson@medlegacy.local',
    '2c103f2c4ed1e59c0b4e2e01821770fa',
    N'Alice Johnson',
    'Patient',
    N'Patient reports mild seasonal allergies. Prescribed Loratadine 10mg. <script>alert("Stored XSS Triggered on Alice Notes!")</script>',
    '4821'
),
(
    2,
    'bob.smith@medlegacy.local',
    '2c103f2c4ed1e59c0b4e2e01821770fa',
    N'Bob Smith',
    'Patient',
    N'CONFIDENTIAL PHI: Routine cardiology follow-up. Blood pressure 128/82. Do not disclose to unauthorized users (IDOR Target).',
    '9304'
),
(
    3,
    'dr.claire@medlegacy.local',
    'MedSalt2025:cb7556a297282230a8af574b1f1267673a82935ed9f955a98d1336411b00c79f',
    N'Dr. Claire Bennett',
    'Admin',
    N'Clinic Administrator account for system audits and secure SHA-256 verification.',
    '1109'
);

SET IDENTITY_INSERT dbo.Patients OFF;
GO

-- 6. Seed Data: LabReports (IDENTITY starts at 101)
SET IDENTITY_INSERT dbo.LabReports ON;

INSERT INTO dbo.LabReports (ReportId, PatientId, Title, FileName, CreatedAt)
VALUES
(
    101,
    1,
    N'Complete Blood Count (CBC) - Alice Johnson',
    'lab_report_101.txt',
    DATEADD(DAY, -10, GETDATE())
),
(
    102,
    2,
    N'Lipid Panel & Cardiac Markers - Bob Smith (Confidential)',
    'lab_report_102.txt',
    DATEADD(DAY, -5, GETDATE())
),
(
    103,
    3,
    N'Annual Executive Health Screening - Dr. Claire Bennett',
    'lab_report_103.txt',
    DATEADD(DAY, -1, GETDATE())
);

SET IDENTITY_INSERT dbo.LabReports OFF;
GO

-- 7. Verification Queries
SELECT * FROM dbo.Patients;
SELECT * FROM dbo.LabReports;
GO
