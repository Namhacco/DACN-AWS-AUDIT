/*
  Migration 003 – Cho phép AI Validator 3.1 (AI Policy Guard).

  Mục đích: AuditRuns.AIValidatorVersion chấp nhận thêm cặp
  (AuditEngineVersion = '3.0', AIValidatorVersion = '3.1').
  Không thay đổi hay xóa dữ liệu; các cặp cũ vẫn hợp lệ.
  Danh mục phiên bản nguồn: audit/algorithm_registry.py (SUPPORTED_VERSIONS).
*/

SET XACT_ABORT ON;
GO

BEGIN TRANSACTION;

IF EXISTS (
    SELECT 1 FROM sys.check_constraints
    WHERE name = 'CK_AuditRuns_EngineValidatorVersion'
      AND parent_object_id = OBJECT_ID('dbo.AuditRuns')
)
    ALTER TABLE dbo.AuditRuns
        DROP CONSTRAINT CK_AuditRuns_EngineValidatorVersion;

ALTER TABLE dbo.AuditRuns WITH CHECK
    ADD CONSTRAINT CK_AuditRuns_EngineValidatorVersion CHECK (
        (AuditEngineVersion = '2.0' AND AIValidatorVersion = '2.1')
        OR (
            AuditEngineVersion = '3.0'
            AND AIValidatorVersion IN ('2.1', '3.0', '3.1')
        )
    );

COMMIT TRANSACTION;
GO
