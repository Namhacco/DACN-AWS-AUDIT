"""Anh dai dien nguoi dung (Phase 4.2).

- Trinh duyet cat anh vuong va nen san (JPEG/PNG), gui len dang data URL base64.
- May chu KHONG tin MIME khai bao: kiem tra chu ky tep (magic bytes), kich thuoc
  tep va kich thuoc anh, roi luu vao dbo.UserAvatars (migration 005).
- Xem anh: chinh chu hoac ADMIN. Doi/go anh: chi chinh chu.
- Moi lan doi/go anh deu ghi nhat ky hoat dong (hash chain) trong cung transaction.
"""

import base64
import binascii
import hashlib
import re
import struct

from flask import Blueprint, Response, jsonify, request

from database.database import get_connection
from web.web_access import current_user, json_error, log_activity_in_transaction

avatar_bp = Blueprint("avatar", __name__)

MAX_AVATAR_BYTES = 512 * 1024
MIN_SIDE = 64
MAX_SIDE = 1024

DATA_URL = re.compile(r"^data:(image/(?:jpeg|png));base64,([A-Za-z0-9+/=]+)$")


def detect_mime(data):
    """Xac dinh dinh dang that tu noi dung tep."""

    if data[:3] == b"\xff\xd8\xff" and data[-2:] == b"\xff\xd9":
        return "image/jpeg"

    if data[:8] == b"\x89PNG\r\n\x1a\n" and data[12:16] == b"IHDR":
        return "image/png"

    return None


def image_size(data, mime):
    """Doc (rong, cao) tu header PNG/JPEG; None neu khong doc duoc."""

    if mime == "image/png":
        return struct.unpack(">II", data[16:24])

    index = 2
    while index + 9 < len(data):
        if data[index] != 0xFF:
            return None
        marker = data[index + 1]
        length = struct.unpack(">H", data[index + 2:index + 4])[0]
        # SOF0..SOF15 (tru DHT C4, JPG C8, DAC CC) chua kich thuoc anh.
        if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
            height, width = struct.unpack(">HH", data[index + 5:index + 9])
            return width, height
        index += 2 + length

    return None


def decode_avatar(payload):
    """Tra ve (mime, bytes) hop le hoac nem ValueError voi thong bao tieng Viet."""

    if not isinstance(payload, dict) or not isinstance(payload.get("image"), str):
        raise ValueError("Thiếu dữ liệu ảnh.")

    match = DATA_URL.match(payload["image"])
    if not match:
        raise ValueError("Chỉ nhận ảnh JPEG hoặc PNG.")

    try:
        data = base64.b64decode(match.group(2), validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("Dữ liệu ảnh bị hỏng.")

    if not data or len(data) > MAX_AVATAR_BYTES:
        raise ValueError("Ảnh phải nhỏ hơn 512 KB.")

    mime = detect_mime(data)
    if mime is None or mime != match.group(1):
        raise ValueError("Nội dung tệp không phải ảnh JPEG/PNG hợp lệ.")

    size = image_size(data, mime)
    if not size or not all(MIN_SIDE <= side <= MAX_SIDE for side in size):
        raise ValueError(f"Kích thước ảnh phải từ {MIN_SIDE} đến {MAX_SIDE} px.")

    return mime, data


@avatar_bp.route("/api/avatar/<int:user_id>")
def get_avatar_api(user_id):

    user = current_user()
    if user["user_id"] != user_id and user["role"] != "ADMIN":
        return json_error("Bạn không có quyền xem ảnh này.", 403)

    connection = get_connection()
    try:
        row = connection.cursor().execute(
            "SELECT MimeType, ImageData, ImageSha256 FROM dbo.UserAvatars WHERE UserID = ?",
            user_id,
        ).fetchone()
    finally:
        connection.close()

    if row is None:
        # 204: chua co anh -> giao dien hien chu cai dau, khong bao loi.
        return Response(status=204)

    etag = row.ImageSha256
    if request.if_none_match and etag in request.if_none_match:
        return Response(status=304)

    response = Response(bytes(row.ImageData), mimetype=row.MimeType)
    response.set_etag(etag)
    response.headers["Content-Disposition"] = "inline"
    return response


@avatar_bp.route("/api/avatar", methods=["POST"])
def upload_avatar_api():

    if not request.is_json:
        return json_error("Yêu cầu phải sử dụng JSON.", 415)

    try:
        mime, data = decode_avatar(request.get_json(silent=True))
    except ValueError as error:
        return json_error(str(error), 400)

    user = current_user()
    digest = hashlib.sha256(data).hexdigest()

    connection = get_connection()
    try:
        cursor = connection.cursor()
        cursor.execute(
            """
            MERGE dbo.UserAvatars WITH (HOLDLOCK) AS t
            USING (SELECT ? AS UserID) AS s ON t.UserID = s.UserID
            WHEN MATCHED THEN UPDATE SET MimeType = ?, ImageData = ?, ImageSha256 = ?,
                 UpdatedAtUtc = SYSUTCDATETIME()
            WHEN NOT MATCHED THEN INSERT (UserID, MimeType, ImageData, ImageSha256)
                 VALUES (?, ?, ?, ?);
            """,
            user["user_id"], mime, data, digest,
            user["user_id"], mime, data, digest,
        )
        log_activity_in_transaction(
            cursor, "AVATAR_UPDATED",
            {"mime": mime, "bytes": len(data), "sha256": digest}, 200,
        )
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()

    return jsonify({"status": "SUCCESS", "message": "Đã cập nhật ảnh đại diện.", "version": digest[:12]})


@avatar_bp.route("/api/avatar", methods=["DELETE"])
def delete_avatar_api():

    user = current_user()

    connection = get_connection()
    try:
        cursor = connection.cursor()
        cursor.execute("DELETE FROM dbo.UserAvatars WHERE UserID = ?", user["user_id"])
        removed = cursor.rowcount > 0
        if removed:
            log_activity_in_transaction(cursor, "AVATAR_REMOVED", None, 200)
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()

    return jsonify({"status": "SUCCESS", "message": "Đã gỡ ảnh đại diện." if removed else "Chưa có ảnh đại diện."})
