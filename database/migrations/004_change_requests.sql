/*
  Migration 004 – Approval Records & AWS Change History (Execution Engine).

  dbo.ChangeRequests: mỗi yêu cầu thay đổi AWS (thủ công hoặc AI đề xuất) từ lúc tạo,
  phê duyệt, thực thi đến xác minh read-after-write. Lịch sử chuyển trạng thái được ghi
  song song vào dbo.UserActivityLogs (hash chain, append-only) trong cùng transaction.

  Không sửa/xóa bảng hay dữ liệu hiện có.
*/

SET XACT_ABORT ON;
GO

IF OBJECT_ID('dbo.ChangeRequests', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.ChangeRequests (
        RequestID           INT IDENTITY(1,1) NOT NULL
            CONSTRAINT PK_ChangeRequests PRIMARY KEY,
        RequestUid          UNIQUEIDENTIFIER NOT NULL
            CONSTRAINT DF_ChangeRequests_Uid DEFAULT (NEWID())
            CONSTRAINT UQ_ChangeRequests_Uid UNIQUE,
        ActionType          VARCHAR(50)    NOT NULL,
        AccountID           CHAR(12)       NOT NULL
            CONSTRAINT FK_ChangeRequests_Account
            REFERENCES dbo.AwsAccounts (AccountID),
        Region              VARCHAR(30)    NOT NULL,
        ResourceType        VARCHAR(50)    NOT NULL,
        ResourceID          VARCHAR(64)    NULL,
        Parameters          NVARCHAR(MAX)  NOT NULL,
        ParametersSha256    CHAR(64)       NOT NULL,
        Justification       NVARCHAR(1000) NOT NULL,
        RiskLevel           VARCHAR(10)    NOT NULL,
        Source              VARCHAR(10)    NOT NULL,
        FindingID           CHAR(64)       NULL,
        SafetyReport        NVARCHAR(MAX)  NOT NULL,
        Status              VARCHAR(25)    NOT NULL,
        RequestedBy         INT            NOT NULL
            CONSTRAINT FK_ChangeRequests_RequestedBy REFERENCES dbo.Users (UserID),
        RequestedAtUtc      DATETIME2(6)   NOT NULL
            CONSTRAINT DF_ChangeRequests_RequestedAt DEFAULT (SYSUTCDATETIME()),
        ReviewedBy          INT            NULL
            CONSTRAINT FK_ChangeRequests_ReviewedBy REFERENCES dbo.Users (UserID),
        ReviewedAtUtc       DATETIME2(6)   NULL,
        ReviewComment       NVARCHAR(1000) NULL,
        SelfApproved        BIT            NOT NULL
            CONSTRAINT DF_ChangeRequests_SelfApproved DEFAULT (0),
        AcknowledgedWarnings NVARCHAR(MAX) NULL,
        ExecutedBy          INT            NULL
            CONSTRAINT FK_ChangeRequests_ExecutedBy REFERENCES dbo.Users (UserID),
        ExecutionStartedAtUtc DATETIME2(6) NULL,
        CompletedAtUtc      DATETIME2(6)   NULL,
        ExecutionResult     NVARCHAR(MAX)  NULL,
        ErrorCode           VARCHAR(100)   NULL,

        CONSTRAINT CK_ChangeRequests_Risk
            CHECK (RiskLevel IN ('LOW', 'MEDIUM', 'HIGH')),
        CONSTRAINT CK_ChangeRequests_Source
            CHECK (Source IN ('MANUAL', 'AI')),
        CONSTRAINT CK_ChangeRequests_Status
            CHECK (Status IN (
                'PENDING_APPROVAL', 'APPROVED', 'REJECTED', 'CANCELLED',
                'EXECUTING', 'SUCCEEDED', 'FAILED', 'VERIFICATION_FAILED'
            )),
        CONSTRAINT CK_ChangeRequests_ParametersJson
            CHECK (ISJSON(Parameters) = 1),
        CONSTRAINT CK_ChangeRequests_SafetyJson
            CHECK (ISJSON(SafetyReport) = 1),
        CONSTRAINT CK_ChangeRequests_ResultJson
            CHECK (ExecutionResult IS NULL OR ISJSON(ExecutionResult) = 1),
        CONSTRAINT CK_ChangeRequests_AckJson
            CHECK (AcknowledgedWarnings IS NULL OR ISJSON(AcknowledgedWarnings) = 1),
        CONSTRAINT CK_ChangeRequests_AiFinding
            CHECK (Source = 'MANUAL' OR FindingID IS NOT NULL),
        -- Đã qua bước duyệt thì phải có người duyệt và thời điểm duyệt.
        CONSTRAINT CK_ChangeRequests_Reviewed
            CHECK (
                Status IN ('PENDING_APPROVAL', 'CANCELLED')
                OR (ReviewedBy IS NOT NULL AND ReviewedAtUtc IS NOT NULL)
            ),
        -- Chỉ trạng thái đã/đang thực thi mới có người thực thi.
        CONSTRAINT CK_ChangeRequests_Executed
            CHECK (
                Status NOT IN ('EXECUTING', 'SUCCEEDED', 'FAILED', 'VERIFICATION_FAILED')
                OR (ExecutedBy IS NOT NULL AND ExecutionStartedAtUtc IS NOT NULL)
            )
    );

    CREATE INDEX IX_ChangeRequests_Status
        ON dbo.ChangeRequests (Status, RequestedAtUtc DESC);

    CREATE INDEX IX_ChangeRequests_RequestedBy
        ON dbo.ChangeRequests (RequestedBy, RequestedAtUtc DESC);
END;
GO
