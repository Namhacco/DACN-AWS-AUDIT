/*
    Migration 002 - Phase 2: User Management & Fine-grained Permissions
    Database: AWS_Security_Audit

    - THEM cot vao dbo.Users (co DEFAULT, khong doi du lieu hien co):
        MustChangePassword, UpdatedAt, CreatedBy.
    - THEM bang: dbo.Permissions (danh muc quyen),
                 dbo.RolePermissions (quyen mac dinh theo Role),
                 dbo.UserPermissions (cap / thu hoi theo User + pham vi),
                 dbo.AwsAccounts (tai khoan AWS duoc quan ly).
    - Khong tao bang Roles rieng: Role da la cot dbo.Users.Role
      voi rang buoc CK_Users_Role (ADMIN, EMPLOYEE).
    - Idempotent.
*/

SET NOCOUNT ON;
SET XACT_ABORT ON;

IF DB_NAME() <> N'AWS_Security_Audit'
    THROW 50200, 'Wrong database context.', 1;

IF OBJECT_ID(N'dbo.UserActivityLogs', N'U') IS NULL
    THROW 50201, 'Migration 001 must be applied first.', 1;

BEGIN TRANSACTION;

-- ---------- dbo.Users: cot moi ----------

IF COL_LENGTH(N'dbo.Users', N'MustChangePassword') IS NULL
    ALTER TABLE dbo.Users
        ADD MustChangePassword BIT NOT NULL
            CONSTRAINT DF_Users_MustChangePassword DEFAULT (0);

IF COL_LENGTH(N'dbo.Users', N'UpdatedAt') IS NULL
    ALTER TABLE dbo.Users
        ADD UpdatedAt DATETIMEOFFSET NULL;

IF COL_LENGTH(N'dbo.Users', N'CreatedBy') IS NULL
    ALTER TABLE dbo.Users
        ADD CreatedBy INT NULL
            CONSTRAINT FK_Users_CreatedBy REFERENCES dbo.Users(UserID);

-- ---------- Danh muc quyen ----------

IF OBJECT_ID(N'dbo.Permissions', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.Permissions (
        PermissionCode  VARCHAR(50)   NOT NULL
            CONSTRAINT PK_Permissions PRIMARY KEY,
        DisplayName     NVARCHAR(100) NOT NULL,
        Category        VARCHAR(30)   NOT NULL,
        Description     NVARCHAR(300) NULL,
        SupportsScope   BIT           NOT NULL
            CONSTRAINT DF_Permissions_SupportsScope DEFAULT (0),
        SortOrder       INT           NOT NULL
    );
END;

MERGE dbo.Permissions AS target
USING (VALUES
    ('VIEW_DASHBOARD',        N'Xem Dashboard',              'MONITORING', N'Xem tổng quan hệ thống.',                          0, 10),
    ('RUN_AUDIT',             N'Chạy kiểm toán',             'AUDIT',      N'Khởi động phiên kiểm toán AWS.',                   0, 20),
    ('VIEW_FINDINGS',         N'Xem Findings',               'AUDIT',      N'Xem phát hiện bảo mật.',                           0, 30),
    ('VIEW_AUDIT_HISTORY',    N'Xem lịch sử kiểm toán',      'AUDIT',      N'Xem lịch sử và tái kiểm toán.',                    0, 40),
    ('VIEW_REPORTS',          N'Xem báo cáo',                'AUDIT',      N'Xem và tải báo cáo kiểm toán.',                    0, 50),
    ('VIEW_ALERTS',           N'Xem cảnh báo',               'MONITORING', N'Xem cảnh báo bảo mật.',                            0, 60),
    ('ACKNOWLEDGE_ALERTS',    N'Xác nhận cảnh báo',          'MONITORING', N'Đánh dấu cảnh báo đã xử lý.',                      0, 70),
    ('VIEW_AWS_RESOURCES',    N'Xem tài nguyên AWS',         'AWS_READ',   N'Xem tài nguyên AWS trong phạm vi được cấp.',       1, 80),
    ('VIEW_AI_DIAGNOSIS',     N'Xem AI chẩn đoán',           'AI',         N'Xem chẩn đoán và đề xuất của AI.',                 0, 90),
    ('EXECUTE_AI_REMEDIATION',N'Thực thi AI Remediation',    'AI',         N'Gửi / thực thi đề xuất khắc phục của AI.',         1, 100),
    ('MANAGE_VPC',            N'Quản lý VPC',                'AWS_WRITE',  N'Thay đổi thuộc tính VPC qua AWS API.',             1, 110),
    ('MANAGE_SUBNETS',        N'Quản lý Subnets',            'AWS_WRITE',  N'Tạo / sửa / xóa Subnet.',                          1, 120),
    ('MANAGE_ROUTE_TABLES',   N'Quản lý Route Tables',       'AWS_WRITE',  N'Quản lý route và association.',                    1, 130),
    ('MANAGE_SECURITY_GROUPS',N'Quản lý Security Groups',    'AWS_WRITE',  N'Authorize / revoke rule.',                         1, 140),
    ('MANAGE_NETWORK_ACL',    N'Quản lý Network ACL',        'AWS_WRITE',  N'Quản lý rule và association NACL.',                1, 150),
    ('MANAGE_GATEWAYS',       N'Quản lý Gateways',           'AWS_WRITE',  N'Internet Gateway / NAT Gateway.',                  1, 160),
    ('MANAGE_ELASTIC_IP',     N'Quản lý Elastic IP',         'AWS_WRITE',  N'Cấp phát / gắn / gỡ Elastic IP.',                  1, 170),
    ('MANAGE_AWS_TAGS',       N'Quản lý AWS Tags',           'AWS_WRITE',  N'Thêm / xóa Tags.',                                 1, 180),
    ('VIEW_AUDIT_LOGS',       N'Xem nhật ký hoạt động',      'MONITORING', N'Xem nhật ký hoạt động của chính mình.',            0, 190)
) AS source (PermissionCode, DisplayName, Category, Description, SupportsScope, SortOrder)
ON target.PermissionCode = source.PermissionCode
WHEN NOT MATCHED THEN
    INSERT (PermissionCode, DisplayName, Category, Description, SupportsScope, SortOrder)
    VALUES (source.PermissionCode, source.DisplayName, source.Category,
            source.Description, source.SupportsScope, source.SortOrder);

-- ---------- Quyen mac dinh theo Role ----------

IF OBJECT_ID(N'dbo.RolePermissions', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.RolePermissions (
        Role            VARCHAR(20) NOT NULL
            CONSTRAINT CK_RolePermissions_Role CHECK (Role IN ('ADMIN', 'EMPLOYEE')),
        PermissionCode  VARCHAR(50) NOT NULL
            CONSTRAINT FK_RolePermissions_Permissions
            REFERENCES dbo.Permissions(PermissionCode),
        CONSTRAINT PK_RolePermissions PRIMARY KEY (Role, PermissionCode)
    );

    -- Giu nguyen hanh vi hien tai cua EMPLOYEE (chi doc + chay kiem toan).
    INSERT INTO dbo.RolePermissions (Role, PermissionCode)
    VALUES
        ('EMPLOYEE', 'VIEW_DASHBOARD'),
        ('EMPLOYEE', 'RUN_AUDIT'),
        ('EMPLOYEE', 'VIEW_FINDINGS'),
        ('EMPLOYEE', 'VIEW_AUDIT_HISTORY'),
        ('EMPLOYEE', 'VIEW_REPORTS'),
        ('EMPLOYEE', 'VIEW_ALERTS'),
        ('EMPLOYEE', 'ACKNOWLEDGE_ALERTS'),
        ('EMPLOYEE', 'VIEW_AWS_RESOURCES'),
        ('EMPLOYEE', 'VIEW_AI_DIAGNOSIS'),
        ('EMPLOYEE', 'VIEW_AUDIT_LOGS');
END;

-- ---------- Tai khoan AWS ----------

IF OBJECT_ID(N'dbo.AwsAccounts', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.AwsAccounts (
        AccountID     CHAR(12)      NOT NULL
            CONSTRAINT PK_AwsAccounts PRIMARY KEY
            CONSTRAINT CK_AwsAccounts_ID CHECK (AccountID NOT LIKE '%[^0-9]%'),
        AccountName   NVARCHAR(100) NOT NULL,
        DefaultRegion VARCHAR(30)   NULL,
        IsActive      BIT           NOT NULL
            CONSTRAINT DF_AwsAccounts_IsActive DEFAULT (1),
        CreatedAt     DATETIMEOFFSET NOT NULL
            CONSTRAINT DF_AwsAccounts_CreatedAt DEFAULT SYSDATETIMEOFFSET()
    );

    -- Khoi tao tu cac tai khoan da xuat hien trong lich su kiem toan.
    INSERT INTO dbo.AwsAccounts (AccountID, AccountName, DefaultRegion)
    SELECT r.AccountID,
           N'AWS ' + r.AccountID,
           (SELECT TOP 1 x.Region FROM dbo.AuditRuns x
            WHERE x.AccountID = r.AccountID ORDER BY x.SavedAt DESC)
    FROM (SELECT DISTINCT AccountID FROM dbo.AuditRuns
          WHERE LEN(AccountID) = 12) r;
END;

-- ---------- Quyen theo User + pham vi ----------

IF OBJECT_ID(N'dbo.UserPermissions', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.UserPermissions (
        UserPermissionID BIGINT IDENTITY(1,1) NOT NULL
            CONSTRAINT PK_UserPermissions PRIMARY KEY,
        UserID           INT NOT NULL
            CONSTRAINT FK_UserPermissions_Users REFERENCES dbo.Users(UserID),
        PermissionCode   VARCHAR(50) NOT NULL
            CONSTRAINT FK_UserPermissions_Permissions
            REFERENCES dbo.Permissions(PermissionCode),
        Effect           VARCHAR(5) NOT NULL
            CONSTRAINT CK_UserPermissions_Effect CHECK (Effect IN ('ALLOW', 'DENY')),
        -- NULL = moi gia tri.
        AccountID        CHAR(12) NULL
            CONSTRAINT FK_UserPermissions_AwsAccounts
            REFERENCES dbo.AwsAccounts(AccountID),
        Region           VARCHAR(30)  NULL,
        ResourceType     VARCHAR(50)  NULL,
        ResourceID       VARCHAR(100) NULL,
        ActionType       VARCHAR(50)  NULL,
        IsActive         BIT NOT NULL
            CONSTRAINT DF_UserPermissions_IsActive DEFAULT (1),
        GrantedBy        INT NOT NULL
            CONSTRAINT FK_UserPermissions_GrantedBy REFERENCES dbo.Users(UserID),
        GrantedAt        DATETIMEOFFSET NOT NULL
            CONSTRAINT DF_UserPermissions_GrantedAt DEFAULT SYSDATETIMEOFFSET(),
        RevokedBy        INT NULL
            CONSTRAINT FK_UserPermissions_RevokedBy REFERENCES dbo.Users(UserID),
        RevokedAt        DATETIMEOFFSET NULL,
        CONSTRAINT CK_UserPermissions_Revoke CHECK (
            (IsActive = 1 AND RevokedAt IS NULL AND RevokedBy IS NULL)
            OR (IsActive = 0 AND RevokedAt IS NOT NULL AND RevokedBy IS NOT NULL)
        )
    );

    CREATE INDEX IX_UserPermissions_User_Active
        ON dbo.UserPermissions (UserID, IsActive)
        INCLUDE (PermissionCode, Effect, AccountID, Region,
                 ResourceType, ResourceID, ActionType);
END;

COMMIT TRANSACTION;
