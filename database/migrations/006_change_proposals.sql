/*
  Migration 006 – Phương án sửa do AI đề xuất (Subnet, Inbound/Outbound rule).

  dbo.ChangeProposals: mỗi dòng là MỘT phương án AI đề xuất cho một yêu cầu bị Safety Check
  chặn/cảnh báo. Các lần đề xuất của cùng một vấn đề có chung CaseUid (tối đa 3 lần).
  - PROPOSED : chờ ADMIN xem xét.
  - ACCEPTED : ADMIN duyệt -> đã tạo yêu cầu thay đổi (ResultRequestID) theo quy trình thường.
  - REJECTED : ADMIN thấy không hợp lý, yêu cầu phương án khác (ReviewComment là lý do).
  - MANUAL   : ADMIN đóng phương án để tự sửa bằng tay.
  AI không gọi AWS và không thực thi: mọi thay đổi vẫn đi qua dbo.ChangeRequests
  (Safety Check, phê duyệt, thực thi bằng aws-remediation, xác minh đọc lại).

  Bảng mới; không sửa/xóa bảng hay dữ liệu hiện có.
*/

SET XACT_ABORT ON;
GO

IF OBJECT_ID('dbo.ChangeProposals', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.ChangeProposals (
        ProposalID          INT IDENTITY(1,1) NOT NULL
            CONSTRAINT PK_ChangeProposals PRIMARY KEY,
        CaseUid             UNIQUEIDENTIFIER NOT NULL,
        Attempt             TINYINT        NOT NULL,
        ActionType          VARCHAR(50)    NOT NULL,
        AccountID           CHAR(12)       NOT NULL
            CONSTRAINT FK_ChangeProposals_Account
            REFERENCES dbo.AwsAccounts (AccountID),
        Region              VARCHAR(30)    NOT NULL,
        OriginalRequestID   INT            NULL
            CONSTRAINT FK_ChangeProposals_OriginalRequest
            REFERENCES dbo.ChangeRequests (RequestID),
        OriginalParameters  NVARCHAR(MAX)  NOT NULL,
        OriginalSafety      NVARCHAR(MAX)  NOT NULL,
        ProposedParameters  NVARCHAR(MAX)  NOT NULL,
        ProposedSha256      CHAR(64)       NOT NULL,
        ProposalSafety      NVARCHAR(MAX)  NOT NULL,
        Explanation         NVARCHAR(2000) NOT NULL,
        Feedback            NVARCHAR(1000) NULL,
        AiModel             VARCHAR(50)    NOT NULL,
        PromptSha256        CHAR(64)       NOT NULL,
        Status              VARCHAR(20)    NOT NULL,
        RequestedBy         INT            NOT NULL
            CONSTRAINT FK_ChangeProposals_RequestedBy REFERENCES dbo.Users (UserID),
        RequestedAtUtc      DATETIME2(6)   NOT NULL
            CONSTRAINT DF_ChangeProposals_RequestedAt DEFAULT (SYSUTCDATETIME()),
        ReviewedBy          INT            NULL
            CONSTRAINT FK_ChangeProposals_ReviewedBy REFERENCES dbo.Users (UserID),
        ReviewedAtUtc       DATETIME2(6)   NULL,
        ReviewComment       NVARCHAR(1000) NULL,
        ResultRequestID     INT            NULL
            CONSTRAINT FK_ChangeProposals_ResultRequest
            REFERENCES dbo.ChangeRequests (RequestID),

        CONSTRAINT UQ_ChangeProposals_Case_Attempt UNIQUE (CaseUid, Attempt),
        CONSTRAINT CK_ChangeProposals_Attempt
            CHECK (Attempt BETWEEN 1 AND 3),
        CONSTRAINT CK_ChangeProposals_Status
            CHECK (Status IN ('PROPOSED', 'ACCEPTED', 'REJECTED', 'MANUAL')),
        CONSTRAINT CK_ChangeProposals_OriginalJson
            CHECK (ISJSON(OriginalParameters) = 1),
        CONSTRAINT CK_ChangeProposals_OriginalSafetyJson
            CHECK (ISJSON(OriginalSafety) = 1),
        CONSTRAINT CK_ChangeProposals_ProposedJson
            CHECK (ISJSON(ProposedParameters) = 1),
        CONSTRAINT CK_ChangeProposals_ProposalSafetyJson
            CHECK (ISJSON(ProposalSafety) = 1),
        -- Đã xem xét thì phải có người xem xét, thời điểm và ghi chú.
        CONSTRAINT CK_ChangeProposals_Reviewed
            CHECK (Status = 'PROPOSED'
                   OR (ReviewedBy IS NOT NULL AND ReviewedAtUtc IS NOT NULL AND ReviewComment IS NOT NULL)),
        -- Duyệt phương án luôn sinh ra một yêu cầu thay đổi thật.
        CONSTRAINT CK_ChangeProposals_Accepted
            CHECK (Status <> 'ACCEPTED' OR ResultRequestID IS NOT NULL)
    );

    CREATE INDEX IX_ChangeProposals_Status ON dbo.ChangeProposals (Status, ProposalID DESC);
END
GO
