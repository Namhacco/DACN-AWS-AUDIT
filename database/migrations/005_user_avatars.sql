/*
  Migration 005 – Ảnh đại diện người dùng.

  dbo.UserAvatars: mỗi tài khoản tối đa 1 ảnh (đã cắt vuông, nén trên trình duyệt).
  Máy chủ chỉ lưu ảnh JPEG/PNG đã kiểm tra chữ ký tệp, tối đa 512 KB.
  Bảng mới, khóa ngoại tới dbo.Users. Không sửa/xóa bảng hay dữ liệu hiện có.
*/

SET XACT_ABORT ON;
GO

IF OBJECT_ID('dbo.UserAvatars', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.UserAvatars (
        UserID          INT             NOT NULL
            CONSTRAINT PK_UserAvatars PRIMARY KEY
            CONSTRAINT FK_UserAvatars_User
            REFERENCES dbo.Users (UserID),
        MimeType        VARCHAR(20)     NOT NULL
            CONSTRAINT CK_UserAvatars_Mime
            CHECK (MimeType IN ('image/jpeg', 'image/png')),
        ImageData       VARBINARY(MAX)  NOT NULL
            CONSTRAINT CK_UserAvatars_Size
            CHECK (DATALENGTH(ImageData) BETWEEN 1 AND 524288),
        ImageSha256     CHAR(64)        NOT NULL,
        UpdatedAtUtc    DATETIME2(3)    NOT NULL
            CONSTRAINT DF_UserAvatars_Updated DEFAULT (SYSUTCDATETIME())
    );
END
GO
