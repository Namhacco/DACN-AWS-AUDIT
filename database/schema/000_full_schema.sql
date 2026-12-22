/*
  Luoc do day du cua database AWS_Security_Audit (tu dong xuat bang tools/export_schema.py).
  Ngay xuat: 2026-12-22. Da bao gom migration 001-006.
  Chi co cau truc va du lieu danh muc; KHONG co tai khoan, mat khau hay ket qua kiem toan.
  Chay tren database RONG: sqlcmd -S <server> -E -C -d AWS_Security_Audit -b -f 65001 -i 000_full_schema.sql
*/

SET ANSI_NULLS ON;
SET QUOTED_IDENTIFIER ON;
GO

IF OBJECT_ID(N'dbo.AIAnalyses', N'U') IS NULL
CREATE TABLE [dbo].[AIAnalyses] (
    [RunID] varchar(40) NOT NULL,
    [FindingID] char(64) NOT NULL,
    [ModelName] varchar(100) NOT NULL,
    [Cause] nvarchar(MAX) NOT NULL,
    [Risk] nvarchar(MAX) NOT NULL,
    [Recommendation] nvarchar(MAX) NOT NULL,
    [ValidationStatus] varchar(20) NOT NULL,
    [ValidationReasons] nvarchar(MAX) NOT NULL
);
GO

IF OBJECT_ID(N'dbo.AuditFindings', N'U') IS NULL
CREATE TABLE [dbo].[AuditFindings] (
    [RunID] varchar(40) NOT NULL,
    [FindingID] char(64) NOT NULL,
    [RuleID] varchar(20) NOT NULL,
    [GroupID] varchar(50) NOT NULL,
    [VpcID] varchar(50) NOT NULL,
    [Direction] varchar(20) NOT NULL,
    [Protocol] varchar(20) NOT NULL,
    [FromPort] int NULL,
    [ToPort] int NULL,
    [Port] int NULL,
    [Service] varchar(100) NOT NULL,
    [Severity] varchar(20) NOT NULL,
    [RiskScore] int NOT NULL,
    [Sources] nvarchar(MAX) NOT NULL,
    [Issue] nvarchar(MAX) NOT NULL,
    [GroundTruthVersion] varchar(10) NULL,
    [CalculatedRiskScore] int NULL,
    [CalculatedSeverity] varchar(20) NULL,
    [RequiresContextReview] bit NULL,
    [AuditDetails] nvarchar(MAX) NULL
);
GO

IF OBJECT_ID(N'dbo.AuditRuns', N'U') IS NULL
CREATE TABLE [dbo].[AuditRuns] (
    [RunID] varchar(40) NOT NULL,
    [CollectionID] varchar(64) NOT NULL,
    [AccountID] varchar(12) NOT NULL,
    [Region] varchar(50) NOT NULL,
    [Mode] varchar(10) NOT NULL,
    [CollectedAt] datetimeoffset(7) NOT NULL,
    [SavedAt] datetimeoffset(7) NOT NULL,
    [TotalVPCs] int NOT NULL,
    [TotalSecurityGroups] int NOT NULL,
    [TotalFindings] int NOT NULL,
    [CriticalCount] int NOT NULL,
    [HighCount] int NOT NULL,
    [ReviewCount] int NOT NULL,
    [InfoCount] int NOT NULL,
    [AIPassCount] int NOT NULL,
    [AIReviewCount] int NOT NULL,
    [AIFailCount] int NOT NULL,
    [AIPassRate] decimal(5, 2) NOT NULL,
    [AIOverallStatus] varchar(20) NOT NULL,
    [IntegrityStatus] varchar(20) NOT NULL,
    [SnapshotStatus] varchar(20) NOT NULL,
    [FindingsSHA256] char(64) NOT NULL,
    [AuditEngineVersion] varchar(10) NOT NULL,
    [AIValidatorVersion] varchar(10) NOT NULL
);
GO

IF OBJECT_ID(N'dbo.AwsAccounts', N'U') IS NULL
CREATE TABLE [dbo].[AwsAccounts] (
    [AccountID] char(12) NOT NULL,
    [AccountName] nvarchar(100) NOT NULL,
    [DefaultRegion] varchar(30) NULL,
    [IsActive] bit NOT NULL,
    [CreatedAt] datetimeoffset(7) NOT NULL
);
GO

IF OBJECT_ID(N'dbo.ChangeProposals', N'U') IS NULL
CREATE TABLE [dbo].[ChangeProposals] (
    [ProposalID] int IDENTITY(1,1) NOT NULL,
    [CaseUid] uniqueidentifier NOT NULL,
    [Attempt] tinyint NOT NULL,
    [ActionType] varchar(50) NOT NULL,
    [AccountID] char(12) NOT NULL,
    [Region] varchar(30) NOT NULL,
    [OriginalRequestID] int NULL,
    [OriginalParameters] nvarchar(MAX) NOT NULL,
    [OriginalSafety] nvarchar(MAX) NOT NULL,
    [ProposedParameters] nvarchar(MAX) NOT NULL,
    [ProposedSha256] char(64) NOT NULL,
    [ProposalSafety] nvarchar(MAX) NOT NULL,
    [Explanation] nvarchar(2000) NOT NULL,
    [Feedback] nvarchar(1000) NULL,
    [AiModel] varchar(50) NOT NULL,
    [PromptSha256] char(64) NOT NULL,
    [Status] varchar(20) NOT NULL,
    [RequestedBy] int NOT NULL,
    [RequestedAtUtc] datetime2(6) NOT NULL,
    [ReviewedBy] int NULL,
    [ReviewedAtUtc] datetime2(6) NULL,
    [ReviewComment] nvarchar(1000) NULL,
    [ResultRequestID] int NULL
);
GO

IF OBJECT_ID(N'dbo.ChangeRequests', N'U') IS NULL
CREATE TABLE [dbo].[ChangeRequests] (
    [RequestID] int IDENTITY(1,1) NOT NULL,
    [RequestUid] uniqueidentifier NOT NULL,
    [ActionType] varchar(50) NOT NULL,
    [AccountID] char(12) NOT NULL,
    [Region] varchar(30) NOT NULL,
    [ResourceType] varchar(50) NOT NULL,
    [ResourceID] varchar(64) NULL,
    [Parameters] nvarchar(MAX) NOT NULL,
    [ParametersSha256] char(64) NOT NULL,
    [Justification] nvarchar(1000) NOT NULL,
    [RiskLevel] varchar(10) NOT NULL,
    [Source] varchar(10) NOT NULL,
    [FindingID] char(64) NULL,
    [SafetyReport] nvarchar(MAX) NOT NULL,
    [Status] varchar(25) NOT NULL,
    [RequestedBy] int NOT NULL,
    [RequestedAtUtc] datetime2(6) NOT NULL,
    [ReviewedBy] int NULL,
    [ReviewedAtUtc] datetime2(6) NULL,
    [ReviewComment] nvarchar(1000) NULL,
    [SelfApproved] bit NOT NULL,
    [AcknowledgedWarnings] nvarchar(MAX) NULL,
    [ExecutedBy] int NULL,
    [ExecutionStartedAtUtc] datetime2(6) NULL,
    [CompletedAtUtc] datetime2(6) NULL,
    [ExecutionResult] nvarchar(MAX) NULL,
    [ErrorCode] varchar(100) NULL
);
GO

IF OBJECT_ID(N'dbo.LoginHistory', N'U') IS NULL
CREATE TABLE [dbo].[LoginHistory] (
    [LoginID] bigint IDENTITY(1,1) NOT NULL,
    [UserID] int NULL,
    [Username] nvarchar(50) NOT NULL,
    [Success] bit NOT NULL,
    [FailureReason] varchar(50) NULL,
    [IPAddress] varchar(45) NOT NULL,
    [UserAgent] nvarchar(300) NULL,
    [CreatedAtUtc] datetime2(6) NOT NULL
);
GO

IF OBJECT_ID(N'dbo.Permissions', N'U') IS NULL
CREATE TABLE [dbo].[Permissions] (
    [PermissionCode] varchar(50) NOT NULL,
    [DisplayName] nvarchar(100) NOT NULL,
    [Category] varchar(30) NOT NULL,
    [Description] nvarchar(300) NULL,
    [SupportsScope] bit NOT NULL,
    [SortOrder] int NOT NULL
);
GO

IF OBJECT_ID(N'dbo.RolePermissions', N'U') IS NULL
CREATE TABLE [dbo].[RolePermissions] (
    [Role] varchar(20) NOT NULL,
    [PermissionCode] varchar(50) NOT NULL
);
GO

IF OBJECT_ID(N'dbo.SecurityAlerts', N'U') IS NULL
CREATE TABLE [dbo].[SecurityAlerts] (
    [AlertID] bigint IDENTITY(1,1) NOT NULL,
    [RunID] varchar(40) NOT NULL,
    [FindingID] char(64) NOT NULL,
    [Severity] varchar(20) NOT NULL,
    [AlertTitle] nvarchar(255) NOT NULL,
    [AlertMessage] nvarchar(MAX) NOT NULL,
    [Status] varchar(20) NOT NULL,
    [CreatedAt] datetimeoffset(7) NOT NULL,
    [AcknowledgedAt] datetimeoffset(7) NULL
);
GO

IF OBJECT_ID(N'dbo.SecurityGroups', N'U') IS NULL
CREATE TABLE [dbo].[SecurityGroups] (
    [RunID] varchar(40) NOT NULL,
    [GroupID] varchar(50) NOT NULL,
    [VpcID] varchar(50) NOT NULL,
    [GroupName] nvarchar(255) NOT NULL,
    [Description] nvarchar(MAX) NULL,
    [InboundRules] nvarchar(MAX) NOT NULL,
    [OutboundRules] nvarchar(MAX) NOT NULL,
    [RawData] nvarchar(MAX) NOT NULL
);
GO

IF OBJECT_ID(N'dbo.UserActivityLogs', N'U') IS NULL
CREATE TABLE [dbo].[UserActivityLogs] (
    [ActivityID] bigint IDENTITY(1,1) NOT NULL,
    [UserID] int NULL,
    [Username] nvarchar(50) NULL,
    [Role] varchar(20) NULL,
    [Action] varchar(100) NOT NULL,
    [HttpMethod] varchar(10) NULL,
    [RequestPath] nvarchar(400) NULL,
    [StatusCode] int NULL,
    [Details] nvarchar(MAX) NULL,
    [IPAddress] varchar(45) NULL,
    [UserAgent] nvarchar(300) NULL,
    [CreatedAtUtc] datetime2(6) NOT NULL,
    [PrevHash] char(64) NOT NULL,
    [RowHash] char(64) NOT NULL
);
GO

IF OBJECT_ID(N'dbo.UserAvatars', N'U') IS NULL
CREATE TABLE [dbo].[UserAvatars] (
    [UserID] int NOT NULL,
    [MimeType] varchar(20) NOT NULL,
    [ImageData] varbinary(MAX) NOT NULL,
    [ImageSha256] char(64) NOT NULL,
    [UpdatedAtUtc] datetime2(3) NOT NULL
);
GO

IF OBJECT_ID(N'dbo.UserPermissions', N'U') IS NULL
CREATE TABLE [dbo].[UserPermissions] (
    [UserPermissionID] bigint IDENTITY(1,1) NOT NULL,
    [UserID] int NOT NULL,
    [PermissionCode] varchar(50) NOT NULL,
    [Effect] varchar(5) NOT NULL,
    [AccountID] char(12) NULL,
    [Region] varchar(30) NULL,
    [ResourceType] varchar(50) NULL,
    [ResourceID] varchar(100) NULL,
    [ActionType] varchar(50) NULL,
    [IsActive] bit NOT NULL,
    [GrantedBy] int NOT NULL,
    [GrantedAt] datetimeoffset(7) NOT NULL,
    [RevokedBy] int NULL,
    [RevokedAt] datetimeoffset(7) NULL
);
GO

IF OBJECT_ID(N'dbo.Users', N'U') IS NULL
CREATE TABLE [dbo].[Users] (
    [UserID] int IDENTITY(1,1) NOT NULL,
    [Username] nvarchar(50) NOT NULL,
    [PasswordHash] nvarchar(512) NOT NULL,
    [FullName] nvarchar(100) NOT NULL,
    [Role] varchar(20) NOT NULL,
    [IsActive] bit NOT NULL,
    [CreatedAt] datetimeoffset(7) NOT NULL,
    [LastLoginAt] datetimeoffset(7) NULL,
    [MustChangePassword] bit NOT NULL,
    [UpdatedAt] datetimeoffset(7) NULL,
    [CreatedBy] int NULL
);
GO

IF OBJECT_ID(N'dbo.VPCs', N'U') IS NULL
CREATE TABLE [dbo].[VPCs] (
    [RunID] varchar(40) NOT NULL,
    [VpcID] varchar(50) NOT NULL,
    [VpcName] nvarchar(255) NULL,
    [CidrBlock] varchar(50) NOT NULL,
    [State] varchar(30) NOT NULL,
    [IsDefault] bit NOT NULL,
    [RawData] nvarchar(MAX) NOT NULL
);
GO

ALTER TABLE [dbo].[AIAnalyses] ADD CONSTRAINT [PK_AIAnalyses] PRIMARY KEY CLUSTERED ([RunID], [FindingID]);
ALTER TABLE [dbo].[AIAnalyses] ADD CONSTRAINT [CK_AI_ValidationReasons] CHECK (isjson([ValidationReasons])=(1));
ALTER TABLE [dbo].[AIAnalyses] ADD CONSTRAINT [CK_AI_ValidationStatus] CHECK ([ValidationStatus]='FAIL' OR [ValidationStatus]='REVIEW' OR [ValidationStatus]='PASS');
GO

ALTER TABLE [dbo].[AuditFindings] ADD CONSTRAINT [PK_AuditFindings] PRIMARY KEY CLUSTERED ([RunID], [FindingID]);
ALTER TABLE [dbo].[AuditFindings] ADD CONSTRAINT [CK_Findings_AuditDetails] CHECK ([AuditDetails] IS NULL OR isjson([AuditDetails])=(1));
ALTER TABLE [dbo].[AuditFindings] ADD CONSTRAINT [CK_Findings_CalculatedRiskScore] CHECK ([CalculatedRiskScore] IS NULL OR [CalculatedRiskScore]>=(0) AND [CalculatedRiskScore]<=(100));
ALTER TABLE [dbo].[AuditFindings] ADD CONSTRAINT [CK_Findings_CalculatedSeverity] CHECK ([CalculatedSeverity] IS NULL OR ([CalculatedSeverity]='INFO' OR [CalculatedSeverity]='LOW' OR [CalculatedSeverity]='MEDIUM' OR [CalculatedSeverity]='HIGH' OR [CalculatedSeverity]='CRITICAL'));
ALTER TABLE [dbo].[AuditFindings] ADD CONSTRAINT [CK_Findings_Direction] CHECK ([Direction]='outbound' OR [Direction]='inbound');
ALTER TABLE [dbo].[AuditFindings] ADD CONSTRAINT [CK_Findings_RiskScore] CHECK ([RiskScore]>=(0) AND [RiskScore]<=(100));
ALTER TABLE [dbo].[AuditFindings] ADD CONSTRAINT [CK_Findings_Severity] CHECK ([Severity]='INFO' OR [Severity]='REVIEW' OR [Severity]='HIGH' OR [Severity]='CRITICAL');
ALTER TABLE [dbo].[AuditFindings] ADD CONSTRAINT [CK_Findings_Sources] CHECK (isjson([Sources])=(1));
GO

ALTER TABLE [dbo].[AuditRuns] ADD CONSTRAINT [PK__AuditRun__A259D53D2AED7677] PRIMARY KEY CLUSTERED ([RunID]);
ALTER TABLE [dbo].[AuditRuns] ADD CONSTRAINT [UQ__AuditRun__7DE6BC259E1C33DD] UNIQUE NONCLUSTERED ([CollectionID]);
ALTER TABLE [dbo].[AuditRuns] ADD CONSTRAINT [DF_AuditRuns_EngineVersion] DEFAULT ('2.0') FOR [AuditEngineVersion];
ALTER TABLE [dbo].[AuditRuns] ADD CONSTRAINT [DF_AuditRuns_AIValidatorVersion] DEFAULT ('2.1') FOR [AIValidatorVersion];
ALTER TABLE [dbo].[AuditRuns] ADD CONSTRAINT [CK_AuditRuns_EngineValidatorVersion] CHECK ([AuditEngineVersion]='2.0' AND [AIValidatorVersion]='2.1' OR [AuditEngineVersion]='3.0' AND ([AIValidatorVersion]='3.1' OR [AIValidatorVersion]='3.0' OR [AIValidatorVersion]='2.1'));
ALTER TABLE [dbo].[AuditRuns] ADD CONSTRAINT [CK_AuditRuns_EngineVersion] CHECK ([AuditEngineVersion]='3.0' OR [AuditEngineVersion]='2.0');
GO

ALTER TABLE [dbo].[AwsAccounts] ADD CONSTRAINT [PK_AwsAccounts] PRIMARY KEY CLUSTERED ([AccountID]);
ALTER TABLE [dbo].[AwsAccounts] ADD CONSTRAINT [DF_AwsAccounts_IsActive] DEFAULT ((1)) FOR [IsActive];
ALTER TABLE [dbo].[AwsAccounts] ADD CONSTRAINT [DF_AwsAccounts_CreatedAt] DEFAULT (sysdatetimeoffset()) FOR [CreatedAt];
ALTER TABLE [dbo].[AwsAccounts] ADD CONSTRAINT [CK_AwsAccounts_ID] CHECK (NOT [AccountID] like '%[^0-9]%');
GO

ALTER TABLE [dbo].[ChangeProposals] ADD CONSTRAINT [PK_ChangeProposals] PRIMARY KEY CLUSTERED ([ProposalID]);
ALTER TABLE [dbo].[ChangeProposals] ADD CONSTRAINT [UQ_ChangeProposals_Case_Attempt] UNIQUE NONCLUSTERED ([CaseUid], [Attempt]);
CREATE NONCLUSTERED INDEX [IX_ChangeProposals_Status] ON [dbo].[ChangeProposals] ([Status], [ProposalID] DESC);
ALTER TABLE [dbo].[ChangeProposals] ADD CONSTRAINT [DF_ChangeProposals_RequestedAt] DEFAULT (sysutcdatetime()) FOR [RequestedAtUtc];
ALTER TABLE [dbo].[ChangeProposals] ADD CONSTRAINT [CK_ChangeProposals_Accepted] CHECK ([Status]<>'ACCEPTED' OR [ResultRequestID] IS NOT NULL);
ALTER TABLE [dbo].[ChangeProposals] ADD CONSTRAINT [CK_ChangeProposals_Attempt] CHECK ([Attempt]>=(1) AND [Attempt]<=(3));
ALTER TABLE [dbo].[ChangeProposals] ADD CONSTRAINT [CK_ChangeProposals_OriginalJson] CHECK (isjson([OriginalParameters])=(1));
ALTER TABLE [dbo].[ChangeProposals] ADD CONSTRAINT [CK_ChangeProposals_OriginalSafetyJson] CHECK (isjson([OriginalSafety])=(1));
ALTER TABLE [dbo].[ChangeProposals] ADD CONSTRAINT [CK_ChangeProposals_ProposalSafetyJson] CHECK (isjson([ProposalSafety])=(1));
ALTER TABLE [dbo].[ChangeProposals] ADD CONSTRAINT [CK_ChangeProposals_ProposedJson] CHECK (isjson([ProposedParameters])=(1));
ALTER TABLE [dbo].[ChangeProposals] ADD CONSTRAINT [CK_ChangeProposals_Reviewed] CHECK ([Status]='PROPOSED' OR [ReviewedBy] IS NOT NULL AND [ReviewedAtUtc] IS NOT NULL AND [ReviewComment] IS NOT NULL);
ALTER TABLE [dbo].[ChangeProposals] ADD CONSTRAINT [CK_ChangeProposals_Status] CHECK ([Status]='MANUAL' OR [Status]='REJECTED' OR [Status]='ACCEPTED' OR [Status]='PROPOSED');
GO

ALTER TABLE [dbo].[ChangeRequests] ADD CONSTRAINT [PK_ChangeRequests] PRIMARY KEY CLUSTERED ([RequestID]);
ALTER TABLE [dbo].[ChangeRequests] ADD CONSTRAINT [UQ_ChangeRequests_Uid] UNIQUE NONCLUSTERED ([RequestUid]);
CREATE NONCLUSTERED INDEX [IX_ChangeRequests_Status] ON [dbo].[ChangeRequests] ([Status], [RequestedAtUtc] DESC);
CREATE NONCLUSTERED INDEX [IX_ChangeRequests_RequestedBy] ON [dbo].[ChangeRequests] ([RequestedBy], [RequestedAtUtc] DESC);
ALTER TABLE [dbo].[ChangeRequests] ADD CONSTRAINT [DF_ChangeRequests_Uid] DEFAULT (newid()) FOR [RequestUid];
ALTER TABLE [dbo].[ChangeRequests] ADD CONSTRAINT [DF_ChangeRequests_RequestedAt] DEFAULT (sysutcdatetime()) FOR [RequestedAtUtc];
ALTER TABLE [dbo].[ChangeRequests] ADD CONSTRAINT [DF_ChangeRequests_SelfApproved] DEFAULT ((0)) FOR [SelfApproved];
ALTER TABLE [dbo].[ChangeRequests] ADD CONSTRAINT [CK_ChangeRequests_AckJson] CHECK ([AcknowledgedWarnings] IS NULL OR isjson([AcknowledgedWarnings])=(1));
ALTER TABLE [dbo].[ChangeRequests] ADD CONSTRAINT [CK_ChangeRequests_AiFinding] CHECK ([Source]='MANUAL' OR [FindingID] IS NOT NULL);
ALTER TABLE [dbo].[ChangeRequests] ADD CONSTRAINT [CK_ChangeRequests_Executed] CHECK (NOT ([Status]='VERIFICATION_FAILED' OR [Status]='FAILED' OR [Status]='SUCCEEDED' OR [Status]='EXECUTING') OR [ExecutedBy] IS NOT NULL AND [ExecutionStartedAtUtc] IS NOT NULL);
ALTER TABLE [dbo].[ChangeRequests] ADD CONSTRAINT [CK_ChangeRequests_ParametersJson] CHECK (isjson([Parameters])=(1));
ALTER TABLE [dbo].[ChangeRequests] ADD CONSTRAINT [CK_ChangeRequests_ResultJson] CHECK ([ExecutionResult] IS NULL OR isjson([ExecutionResult])=(1));
ALTER TABLE [dbo].[ChangeRequests] ADD CONSTRAINT [CK_ChangeRequests_Reviewed] CHECK ([Status]='CANCELLED' OR [Status]='PENDING_APPROVAL' OR [ReviewedBy] IS NOT NULL AND [ReviewedAtUtc] IS NOT NULL);
ALTER TABLE [dbo].[ChangeRequests] ADD CONSTRAINT [CK_ChangeRequests_Risk] CHECK ([RiskLevel]='HIGH' OR [RiskLevel]='MEDIUM' OR [RiskLevel]='LOW');
ALTER TABLE [dbo].[ChangeRequests] ADD CONSTRAINT [CK_ChangeRequests_SafetyJson] CHECK (isjson([SafetyReport])=(1));
ALTER TABLE [dbo].[ChangeRequests] ADD CONSTRAINT [CK_ChangeRequests_Source] CHECK ([Source]='AI' OR [Source]='MANUAL');
ALTER TABLE [dbo].[ChangeRequests] ADD CONSTRAINT [CK_ChangeRequests_Status] CHECK ([Status]='VERIFICATION_FAILED' OR [Status]='FAILED' OR [Status]='SUCCEEDED' OR [Status]='EXECUTING' OR [Status]='CANCELLED' OR [Status]='REJECTED' OR [Status]='APPROVED' OR [Status]='PENDING_APPROVAL');
GO

ALTER TABLE [dbo].[LoginHistory] ADD CONSTRAINT [PK_LoginHistory] PRIMARY KEY CLUSTERED ([LoginID]);
CREATE NONCLUSTERED INDEX [IX_LoginHistory_Username_Time] ON [dbo].[LoginHistory] ([Username], [CreatedAtUtc] DESC) INCLUDE ([Success]);
CREATE NONCLUSTERED INDEX [IX_LoginHistory_IP_Time] ON [dbo].[LoginHistory] ([IPAddress], [CreatedAtUtc] DESC) INCLUDE ([Success]);
CREATE NONCLUSTERED INDEX [IX_LoginHistory_User_Time] ON [dbo].[LoginHistory] ([UserID], [CreatedAtUtc] DESC);
ALTER TABLE [dbo].[LoginHistory] ADD CONSTRAINT [DF_LoginHistory_CreatedAtUtc] DEFAULT (sysutcdatetime()) FOR [CreatedAtUtc];
GO

ALTER TABLE [dbo].[Permissions] ADD CONSTRAINT [PK_Permissions] PRIMARY KEY CLUSTERED ([PermissionCode]);
ALTER TABLE [dbo].[Permissions] ADD CONSTRAINT [DF_Permissions_SupportsScope] DEFAULT ((0)) FOR [SupportsScope];
GO

ALTER TABLE [dbo].[RolePermissions] ADD CONSTRAINT [PK_RolePermissions] PRIMARY KEY CLUSTERED ([Role], [PermissionCode]);
ALTER TABLE [dbo].[RolePermissions] ADD CONSTRAINT [CK_RolePermissions_Role] CHECK ([Role]='EMPLOYEE' OR [Role]='ADMIN');
GO

ALTER TABLE [dbo].[SecurityAlerts] ADD CONSTRAINT [PK_SecurityAlerts] PRIMARY KEY CLUSTERED ([AlertID]);
ALTER TABLE [dbo].[SecurityAlerts] ADD CONSTRAINT [UQ_Alerts_Run_Finding] UNIQUE NONCLUSTERED ([RunID], [FindingID]);
ALTER TABLE [dbo].[SecurityAlerts] ADD CONSTRAINT [DF__SecurityA__Statu__6D0D32F4] DEFAULT ('NEW') FOR [Status];
ALTER TABLE [dbo].[SecurityAlerts] ADD CONSTRAINT [DF__SecurityA__Creat__6E01572D] DEFAULT (todatetimeoffset(sysutcdatetime(),'+00:00')) FOR [CreatedAt];
ALTER TABLE [dbo].[SecurityAlerts] ADD CONSTRAINT [CK_Alerts_Acknowledged] CHECK ([Status]='NEW' AND [AcknowledgedAt] IS NULL OR [Status]='ACKNOWLEDGED' AND [AcknowledgedAt] IS NOT NULL);
ALTER TABLE [dbo].[SecurityAlerts] ADD CONSTRAINT [CK_Alerts_Severity] CHECK ([Severity]='HIGH' OR [Severity]='CRITICAL');
ALTER TABLE [dbo].[SecurityAlerts] ADD CONSTRAINT [CK_Alerts_Status] CHECK ([Status]='ACKNOWLEDGED' OR [Status]='NEW');
GO

ALTER TABLE [dbo].[SecurityGroups] ADD CONSTRAINT [PK_SecurityGroups] PRIMARY KEY CLUSTERED ([RunID], [GroupID]);
ALTER TABLE [dbo].[SecurityGroups] ADD CONSTRAINT [CK_SG_Inbound] CHECK (isjson([InboundRules])=(1));
ALTER TABLE [dbo].[SecurityGroups] ADD CONSTRAINT [CK_SG_Outbound] CHECK (isjson([OutboundRules])=(1));
ALTER TABLE [dbo].[SecurityGroups] ADD CONSTRAINT [CK_SG_RawData] CHECK (isjson([RawData])=(1));
GO

ALTER TABLE [dbo].[UserActivityLogs] ADD CONSTRAINT [PK_UserActivityLogs] PRIMARY KEY CLUSTERED ([ActivityID]);
ALTER TABLE [dbo].[UserActivityLogs] ADD CONSTRAINT [UQ_UserActivityLogs_RowHash] UNIQUE NONCLUSTERED ([RowHash]);
CREATE NONCLUSTERED INDEX [IX_UserActivityLogs_User_Time] ON [dbo].[UserActivityLogs] ([UserID], [CreatedAtUtc] DESC);
CREATE NONCLUSTERED INDEX [IX_UserActivityLogs_Action_Time] ON [dbo].[UserActivityLogs] ([Action], [CreatedAtUtc] DESC);
GO

ALTER TABLE [dbo].[UserAvatars] ADD CONSTRAINT [PK_UserAvatars] PRIMARY KEY CLUSTERED ([UserID]);
ALTER TABLE [dbo].[UserAvatars] ADD CONSTRAINT [DF_UserAvatars_Updated] DEFAULT (sysutcdatetime()) FOR [UpdatedAtUtc];
ALTER TABLE [dbo].[UserAvatars] ADD CONSTRAINT [CK_UserAvatars_Mime] CHECK ([MimeType]='image/png' OR [MimeType]='image/jpeg');
ALTER TABLE [dbo].[UserAvatars] ADD CONSTRAINT [CK_UserAvatars_Size] CHECK (datalength([ImageData])>=(1) AND datalength([ImageData])<=(524288));
GO

ALTER TABLE [dbo].[UserPermissions] ADD CONSTRAINT [PK_UserPermissions] PRIMARY KEY CLUSTERED ([UserPermissionID]);
CREATE NONCLUSTERED INDEX [IX_UserPermissions_User_Active] ON [dbo].[UserPermissions] ([UserID], [IsActive]) INCLUDE ([PermissionCode], [Effect], [AccountID], [Region], [ResourceType], [ResourceID], [ActionType]);
ALTER TABLE [dbo].[UserPermissions] ADD CONSTRAINT [DF_UserPermissions_IsActive] DEFAULT ((1)) FOR [IsActive];
ALTER TABLE [dbo].[UserPermissions] ADD CONSTRAINT [DF_UserPermissions_GrantedAt] DEFAULT (sysdatetimeoffset()) FOR [GrantedAt];
ALTER TABLE [dbo].[UserPermissions] ADD CONSTRAINT [CK_UserPermissions_Effect] CHECK ([Effect]='DENY' OR [Effect]='ALLOW');
ALTER TABLE [dbo].[UserPermissions] ADD CONSTRAINT [CK_UserPermissions_Revoke] CHECK ([IsActive]=(1) AND [RevokedAt] IS NULL AND [RevokedBy] IS NULL OR [IsActive]=(0) AND [RevokedAt] IS NOT NULL AND [RevokedBy] IS NOT NULL);
GO

ALTER TABLE [dbo].[Users] ADD CONSTRAINT [PK__Users__1788CCAC9732D8B6] PRIMARY KEY CLUSTERED ([UserID]);
ALTER TABLE [dbo].[Users] ADD CONSTRAINT [UQ__Users__536C85E485F2AEB9] UNIQUE NONCLUSTERED ([Username]);
ALTER TABLE [dbo].[Users] ADD CONSTRAINT [DF_Users_MustChangePassword] DEFAULT ((0)) FOR [MustChangePassword];
ALTER TABLE [dbo].[Users] ADD CONSTRAINT [DF__Users__IsActive__6FE99F9F] DEFAULT ((1)) FOR [IsActive];
ALTER TABLE [dbo].[Users] ADD CONSTRAINT [DF__Users__CreatedAt__70DDC3D8] DEFAULT (sysdatetimeoffset()) FOR [CreatedAt];
ALTER TABLE [dbo].[Users] ADD CONSTRAINT [CK_Users_Role] CHECK ([Role]='EMPLOYEE' OR [Role]='ADMIN');
GO

ALTER TABLE [dbo].[VPCs] ADD CONSTRAINT [PK_VPCs] PRIMARY KEY CLUSTERED ([RunID], [VpcID]);
ALTER TABLE [dbo].[VPCs] ADD CONSTRAINT [CK_VPCs_RawData] CHECK (isjson([RawData])=(1));
GO

ALTER TABLE [dbo].[AIAnalyses] ADD CONSTRAINT [FK_AIAnalyses_Findings] FOREIGN KEY ([RunID], [FindingID]) REFERENCES [dbo].[AuditFindings] ([RunID], [FindingID]);
GO

ALTER TABLE [dbo].[AuditFindings] ADD CONSTRAINT [FK_Findings_SecurityGroups] FOREIGN KEY ([RunID], [GroupID]) REFERENCES [dbo].[SecurityGroups] ([RunID], [GroupID]);
GO

ALTER TABLE [dbo].[ChangeProposals] ADD CONSTRAINT [FK_ChangeProposals_Account] FOREIGN KEY ([AccountID]) REFERENCES [dbo].[AwsAccounts] ([AccountID]);
ALTER TABLE [dbo].[ChangeProposals] ADD CONSTRAINT [FK_ChangeProposals_OriginalRequest] FOREIGN KEY ([OriginalRequestID]) REFERENCES [dbo].[ChangeRequests] ([RequestID]);
ALTER TABLE [dbo].[ChangeProposals] ADD CONSTRAINT [FK_ChangeProposals_RequestedBy] FOREIGN KEY ([RequestedBy]) REFERENCES [dbo].[Users] ([UserID]);
ALTER TABLE [dbo].[ChangeProposals] ADD CONSTRAINT [FK_ChangeProposals_ResultRequest] FOREIGN KEY ([ResultRequestID]) REFERENCES [dbo].[ChangeRequests] ([RequestID]);
ALTER TABLE [dbo].[ChangeProposals] ADD CONSTRAINT [FK_ChangeProposals_ReviewedBy] FOREIGN KEY ([ReviewedBy]) REFERENCES [dbo].[Users] ([UserID]);
GO

ALTER TABLE [dbo].[ChangeRequests] ADD CONSTRAINT [FK_ChangeRequests_Account] FOREIGN KEY ([AccountID]) REFERENCES [dbo].[AwsAccounts] ([AccountID]);
ALTER TABLE [dbo].[ChangeRequests] ADD CONSTRAINT [FK_ChangeRequests_ExecutedBy] FOREIGN KEY ([ExecutedBy]) REFERENCES [dbo].[Users] ([UserID]);
ALTER TABLE [dbo].[ChangeRequests] ADD CONSTRAINT [FK_ChangeRequests_RequestedBy] FOREIGN KEY ([RequestedBy]) REFERENCES [dbo].[Users] ([UserID]);
ALTER TABLE [dbo].[ChangeRequests] ADD CONSTRAINT [FK_ChangeRequests_ReviewedBy] FOREIGN KEY ([ReviewedBy]) REFERENCES [dbo].[Users] ([UserID]);
GO

ALTER TABLE [dbo].[LoginHistory] ADD CONSTRAINT [FK_LoginHistory_Users] FOREIGN KEY ([UserID]) REFERENCES [dbo].[Users] ([UserID]);
GO

ALTER TABLE [dbo].[RolePermissions] ADD CONSTRAINT [FK_RolePermissions_Permissions] FOREIGN KEY ([PermissionCode]) REFERENCES [dbo].[Permissions] ([PermissionCode]);
GO

ALTER TABLE [dbo].[SecurityAlerts] ADD CONSTRAINT [FK_Alerts_Findings] FOREIGN KEY ([RunID], [FindingID]) REFERENCES [dbo].[AuditFindings] ([RunID], [FindingID]);
GO

ALTER TABLE [dbo].[SecurityGroups] ADD CONSTRAINT [FK_SecurityGroups_VPCs] FOREIGN KEY ([RunID], [VpcID]) REFERENCES [dbo].[VPCs] ([RunID], [VpcID]);
GO

ALTER TABLE [dbo].[UserActivityLogs] ADD CONSTRAINT [FK_UserActivityLogs_Users] FOREIGN KEY ([UserID]) REFERENCES [dbo].[Users] ([UserID]);
GO

ALTER TABLE [dbo].[UserAvatars] ADD CONSTRAINT [FK_UserAvatars_User] FOREIGN KEY ([UserID]) REFERENCES [dbo].[Users] ([UserID]);
GO

ALTER TABLE [dbo].[UserPermissions] ADD CONSTRAINT [FK_UserPermissions_AwsAccounts] FOREIGN KEY ([AccountID]) REFERENCES [dbo].[AwsAccounts] ([AccountID]);
ALTER TABLE [dbo].[UserPermissions] ADD CONSTRAINT [FK_UserPermissions_GrantedBy] FOREIGN KEY ([GrantedBy]) REFERENCES [dbo].[Users] ([UserID]);
ALTER TABLE [dbo].[UserPermissions] ADD CONSTRAINT [FK_UserPermissions_Permissions] FOREIGN KEY ([PermissionCode]) REFERENCES [dbo].[Permissions] ([PermissionCode]);
ALTER TABLE [dbo].[UserPermissions] ADD CONSTRAINT [FK_UserPermissions_RevokedBy] FOREIGN KEY ([RevokedBy]) REFERENCES [dbo].[Users] ([UserID]);
ALTER TABLE [dbo].[UserPermissions] ADD CONSTRAINT [FK_UserPermissions_Users] FOREIGN KEY ([UserID]) REFERENCES [dbo].[Users] ([UserID]);
GO

ALTER TABLE [dbo].[Users] ADD CONSTRAINT [FK_Users_CreatedBy] FOREIGN KEY ([CreatedBy]) REFERENCES [dbo].[Users] ([UserID]);
GO

ALTER TABLE [dbo].[VPCs] ADD CONSTRAINT [FK_VPCs_AuditRuns] FOREIGN KEY ([RunID]) REFERENCES [dbo].[AuditRuns] ([RunID]);
GO

-- TR dbo.TR_LoginHistory_Immutable
CREATE   TRIGGER dbo.TR_LoginHistory_Immutable
ON dbo.LoginHistory
INSTEAD OF UPDATE, DELETE
AS
BEGIN
    SET NOCOUNT ON;
    THROW 50110, 'LoginHistory is append-only.', 1;
END;
GO

-- TR dbo.TR_UserActivityLogs_Immutable
CREATE   TRIGGER dbo.TR_UserActivityLogs_Immutable
ON dbo.UserActivityLogs
INSTEAD OF UPDATE, DELETE
AS
BEGIN
    SET NOCOUNT ON;
    THROW 50111, 'UserActivityLogs is append-only.', 1;
END;
GO

IF NOT EXISTS (SELECT 1 FROM dbo.[Permissions])
BEGIN
    INSERT INTO dbo.[Permissions] ([PermissionCode], [DisplayName], [Category], [Description], [SupportsScope], [SortOrder]) VALUES (N'ACKNOWLEDGE_ALERTS', N'Xác nhận cảnh báo', N'MONITORING', N'Đánh dấu cảnh báo đã xử lý.', 0, 70);
    INSERT INTO dbo.[Permissions] ([PermissionCode], [DisplayName], [Category], [Description], [SupportsScope], [SortOrder]) VALUES (N'EXECUTE_AI_REMEDIATION', N'Thực thi AI Remediation', N'AI', N'Gửi / thực thi đề xuất khắc phục của AI.', 1, 100);
    INSERT INTO dbo.[Permissions] ([PermissionCode], [DisplayName], [Category], [Description], [SupportsScope], [SortOrder]) VALUES (N'MANAGE_AWS_TAGS', N'Quản lý AWS Tags', N'AWS_WRITE', N'Thêm / xóa Tags.', 1, 180);
    INSERT INTO dbo.[Permissions] ([PermissionCode], [DisplayName], [Category], [Description], [SupportsScope], [SortOrder]) VALUES (N'MANAGE_ELASTIC_IP', N'Quản lý Elastic IP', N'AWS_WRITE', N'Cấp phát / gắn / gỡ Elastic IP.', 1, 170);
    INSERT INTO dbo.[Permissions] ([PermissionCode], [DisplayName], [Category], [Description], [SupportsScope], [SortOrder]) VALUES (N'MANAGE_GATEWAYS', N'Quản lý Gateways', N'AWS_WRITE', N'Internet Gateway / NAT Gateway.', 1, 160);
    INSERT INTO dbo.[Permissions] ([PermissionCode], [DisplayName], [Category], [Description], [SupportsScope], [SortOrder]) VALUES (N'MANAGE_NETWORK_ACL', N'Quản lý Network ACL', N'AWS_WRITE', N'Quản lý rule và association NACL.', 1, 150);
    INSERT INTO dbo.[Permissions] ([PermissionCode], [DisplayName], [Category], [Description], [SupportsScope], [SortOrder]) VALUES (N'MANAGE_ROUTE_TABLES', N'Quản lý Route Tables', N'AWS_WRITE', N'Quản lý route và association.', 1, 130);
    INSERT INTO dbo.[Permissions] ([PermissionCode], [DisplayName], [Category], [Description], [SupportsScope], [SortOrder]) VALUES (N'MANAGE_SECURITY_GROUPS', N'Quản lý Security Groups', N'AWS_WRITE', N'Authorize / revoke rule.', 1, 140);
    INSERT INTO dbo.[Permissions] ([PermissionCode], [DisplayName], [Category], [Description], [SupportsScope], [SortOrder]) VALUES (N'MANAGE_SUBNETS', N'Quản lý Subnets', N'AWS_WRITE', N'Tạo / sửa / xóa Subnet.', 1, 120);
    INSERT INTO dbo.[Permissions] ([PermissionCode], [DisplayName], [Category], [Description], [SupportsScope], [SortOrder]) VALUES (N'MANAGE_VPC', N'Quản lý VPC', N'AWS_WRITE', N'Thay đổi thuộc tính VPC qua AWS API.', 1, 110);
    INSERT INTO dbo.[Permissions] ([PermissionCode], [DisplayName], [Category], [Description], [SupportsScope], [SortOrder]) VALUES (N'RUN_AUDIT', N'Chạy kiểm toán', N'AUDIT', N'Khởi động phiên kiểm toán AWS.', 0, 20);
    INSERT INTO dbo.[Permissions] ([PermissionCode], [DisplayName], [Category], [Description], [SupportsScope], [SortOrder]) VALUES (N'VIEW_AI_DIAGNOSIS', N'Xem AI chẩn đoán', N'AI', N'Xem chẩn đoán và đề xuất của AI.', 0, 90);
    INSERT INTO dbo.[Permissions] ([PermissionCode], [DisplayName], [Category], [Description], [SupportsScope], [SortOrder]) VALUES (N'VIEW_ALERTS', N'Xem cảnh báo', N'MONITORING', N'Xem cảnh báo bảo mật.', 0, 60);
    INSERT INTO dbo.[Permissions] ([PermissionCode], [DisplayName], [Category], [Description], [SupportsScope], [SortOrder]) VALUES (N'VIEW_AUDIT_HISTORY', N'Xem lịch sử kiểm toán', N'AUDIT', N'Xem lịch sử và tái kiểm toán.', 0, 40);
    INSERT INTO dbo.[Permissions] ([PermissionCode], [DisplayName], [Category], [Description], [SupportsScope], [SortOrder]) VALUES (N'VIEW_AUDIT_LOGS', N'Xem nhật ký hoạt động', N'MONITORING', N'Xem nhật ký hoạt động của chính mình.', 0, 190);
    INSERT INTO dbo.[Permissions] ([PermissionCode], [DisplayName], [Category], [Description], [SupportsScope], [SortOrder]) VALUES (N'VIEW_AWS_RESOURCES', N'Xem tài nguyên AWS', N'AWS_READ', N'Xem tài nguyên AWS trong phạm vi được cấp.', 1, 80);
    INSERT INTO dbo.[Permissions] ([PermissionCode], [DisplayName], [Category], [Description], [SupportsScope], [SortOrder]) VALUES (N'VIEW_DASHBOARD', N'Xem Dashboard', N'MONITORING', N'Xem tổng quan hệ thống.', 0, 10);
    INSERT INTO dbo.[Permissions] ([PermissionCode], [DisplayName], [Category], [Description], [SupportsScope], [SortOrder]) VALUES (N'VIEW_FINDINGS', N'Xem Findings', N'AUDIT', N'Xem phát hiện bảo mật.', 0, 30);
    INSERT INTO dbo.[Permissions] ([PermissionCode], [DisplayName], [Category], [Description], [SupportsScope], [SortOrder]) VALUES (N'VIEW_REPORTS', N'Xem báo cáo', N'AUDIT', N'Xem và tải báo cáo kiểm toán.', 0, 50);
END
GO

IF NOT EXISTS (SELECT 1 FROM dbo.[RolePermissions])
BEGIN
    INSERT INTO dbo.[RolePermissions] ([Role], [PermissionCode]) VALUES (N'EMPLOYEE', N'ACKNOWLEDGE_ALERTS');
    INSERT INTO dbo.[RolePermissions] ([Role], [PermissionCode]) VALUES (N'EMPLOYEE', N'RUN_AUDIT');
    INSERT INTO dbo.[RolePermissions] ([Role], [PermissionCode]) VALUES (N'EMPLOYEE', N'VIEW_AI_DIAGNOSIS');
    INSERT INTO dbo.[RolePermissions] ([Role], [PermissionCode]) VALUES (N'EMPLOYEE', N'VIEW_ALERTS');
    INSERT INTO dbo.[RolePermissions] ([Role], [PermissionCode]) VALUES (N'EMPLOYEE', N'VIEW_AUDIT_HISTORY');
    INSERT INTO dbo.[RolePermissions] ([Role], [PermissionCode]) VALUES (N'EMPLOYEE', N'VIEW_AUDIT_LOGS');
    INSERT INTO dbo.[RolePermissions] ([Role], [PermissionCode]) VALUES (N'EMPLOYEE', N'VIEW_AWS_RESOURCES');
    INSERT INTO dbo.[RolePermissions] ([Role], [PermissionCode]) VALUES (N'EMPLOYEE', N'VIEW_DASHBOARD');
    INSERT INTO dbo.[RolePermissions] ([Role], [PermissionCode]) VALUES (N'EMPLOYEE', N'VIEW_FINDINGS');
    INSERT INTO dbo.[RolePermissions] ([Role], [PermissionCode]) VALUES (N'EMPLOYEE', N'VIEW_REPORTS');
END
GO

IF NOT EXISTS (SELECT 1 FROM dbo.[AwsAccounts])
BEGIN
    INSERT INTO dbo.[AwsAccounts] ([AccountID], [AccountName], [DefaultRegion], [IsActive]) VALUES (N'326204937233', N'AWS 326204937233', N'ap-southeast-2', 1);
END
GO
