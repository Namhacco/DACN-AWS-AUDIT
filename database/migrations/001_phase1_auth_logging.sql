/*
    Migration 001 - Phase 1: Authentication & Activity Logging
    Database: AWS_Security_Audit

    - Chi THEM bang moi: dbo.LoginHistory, dbo.UserActivityLogs.
    - Khong sua, khong xoa du lieu hoac bang hien co.
    - Idempotent: chay lai se bo qua doi tuong da ton tai.
    - Trigger INSTEAD OF UPDATE/DELETE chan chinh sua log.
      UserActivityLogs con co chuoi hash (PrevHash -> RowHash)
      de phat hien chinh sua truc tiep neu trigger bi vo hieu hoa.
*/

SET NOCOUNT ON;
SET XACT_ABORT ON;

IF DB_NAME() <> N'AWS_Security_Audit'
    THROW 50100, 'Wrong database context.', 1;

IF OBJECT_ID(N'dbo.Users', N'U') IS NULL
    THROW 50101, 'Table dbo.Users not found.', 1;

BEGIN TRANSACTION;

IF OBJECT_ID(N'dbo.LoginHistory', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.LoginHistory (
        LoginID        BIGINT IDENTITY(1,1) NOT NULL
            CONSTRAINT PK_LoginHistory PRIMARY KEY,
        UserID         INT NULL
            CONSTRAINT FK_LoginHistory_Users
            REFERENCES dbo.Users(UserID),
        Username       NVARCHAR(50) NOT NULL,
        Success        BIT NOT NULL,
        FailureReason  VARCHAR(50) NULL,
        IPAddress      VARCHAR(45) NOT NULL,
        UserAgent      NVARCHAR(300) NULL,
        CreatedAtUtc   DATETIME2(6) NOT NULL
            CONSTRAINT DF_LoginHistory_CreatedAtUtc
            DEFAULT SYSUTCDATETIME()
    );

    CREATE INDEX IX_LoginHistory_Username_Time
        ON dbo.LoginHistory (Username, CreatedAtUtc DESC)
        INCLUDE (Success);

    CREATE INDEX IX_LoginHistory_IP_Time
        ON dbo.LoginHistory (IPAddress, CreatedAtUtc DESC)
        INCLUDE (Success);

    CREATE INDEX IX_LoginHistory_User_Time
        ON dbo.LoginHistory (UserID, CreatedAtUtc DESC);
END;

IF OBJECT_ID(N'dbo.UserActivityLogs', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.UserActivityLogs (
        ActivityID     BIGINT IDENTITY(1,1) NOT NULL
            CONSTRAINT PK_UserActivityLogs PRIMARY KEY,
        UserID         INT NULL
            CONSTRAINT FK_UserActivityLogs_Users
            REFERENCES dbo.Users(UserID),
        Username       NVARCHAR(50) NULL,
        Role           VARCHAR(20) NULL,
        Action         VARCHAR(100) NOT NULL,
        HttpMethod     VARCHAR(10) NULL,
        RequestPath    NVARCHAR(400) NULL,
        StatusCode     INT NULL,
        Details        NVARCHAR(MAX) NULL,
        IPAddress      VARCHAR(45) NULL,
        UserAgent      NVARCHAR(300) NULL,
        CreatedAtUtc   DATETIME2(6) NOT NULL,
        PrevHash       CHAR(64) NOT NULL,
        RowHash        CHAR(64) NOT NULL
            CONSTRAINT UQ_UserActivityLogs_RowHash UNIQUE
    );

    CREATE INDEX IX_UserActivityLogs_User_Time
        ON dbo.UserActivityLogs (UserID, CreatedAtUtc DESC);

    CREATE INDEX IX_UserActivityLogs_Action_Time
        ON dbo.UserActivityLogs (Action, CreatedAtUtc DESC);
END;

COMMIT TRANSACTION;
GO

CREATE OR ALTER TRIGGER dbo.TR_LoginHistory_Immutable
ON dbo.LoginHistory
INSTEAD OF UPDATE, DELETE
AS
BEGIN
    SET NOCOUNT ON;
    THROW 50110, 'LoginHistory is append-only.', 1;
END;
GO

CREATE OR ALTER TRIGGER dbo.TR_UserActivityLogs_Immutable
ON dbo.UserActivityLogs
INSTEAD OF UPDATE, DELETE
AS
BEGIN
    SET NOCOUNT ON;
    THROW 50111, 'UserActivityLogs is append-only.', 1;
END;
GO
