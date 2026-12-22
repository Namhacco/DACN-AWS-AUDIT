"""Kiem thu anh dai dien: kiem tra noi dung tep, quyen xem/doi anh."""

import base64
import struct
import sys
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from flask import g

import web_app
from web import web_access, web_avatar


def png_bytes(width, height):
    def chunk(kind, data):
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))

    raw = b"".join(b"\x00" + b"\x00\x00\x00" * width for _ in range(height))
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
    )


def jpeg_bytes(width, height):
    sof = b"\xff\xc0" + struct.pack(">HBHHB", 11, 8, height, width, 1) + b"\x01\x11\x00"
    return b"\xff\xd8" + b"\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00" + sof + b"\x00" * 10 + b"\xff\xd9"


def data_url(mime, data):
    return {"image": f"data:{mime};base64," + base64.b64encode(data).decode()}


class DecodeAvatarTests(unittest.TestCase):

    def test_accepts_valid_png_and_jpeg(self):
        mime, _ = web_avatar.decode_avatar(data_url("image/png", png_bytes(128, 128)))
        self.assertEqual(mime, "image/png")
        mime, _ = web_avatar.decode_avatar(data_url("image/jpeg", jpeg_bytes(512, 512)))
        self.assertEqual(mime, "image/jpeg")

    def test_rejects_declared_mime_mismatch(self):
        with self.assertRaises(ValueError):
            web_avatar.decode_avatar(data_url("image/jpeg", png_bytes(128, 128)))

    def test_rejects_non_image_content(self):
        for payload in (
            data_url("image/png", b"<svg onload=alert(1)>"),
            {"image": "data:image/svg+xml;base64,PHN2Zz4="},
            {"image": "data:text/html;base64,PGI+"},
            {"image": "data:image/png;base64,***"},
            {},
            None,
        ):
            with self.assertRaises(ValueError):
                web_avatar.decode_avatar(payload)

    def test_rejects_bad_dimensions_and_size(self):
        with self.assertRaises(ValueError):
            web_avatar.decode_avatar(data_url("image/png", png_bytes(32, 32)))
        with self.assertRaises(ValueError):
            web_avatar.decode_avatar(data_url("image/png", png_bytes(2000, 64)))
        too_big = jpeg_bytes(512, 512)[:-2] + b"\x00" * (web_avatar.MAX_AVATAR_BYTES + 1) + b"\xff\xd9"
        with self.assertRaises(ValueError):
            web_avatar.decode_avatar(data_url("image/jpeg", too_big))


class AvatarAccessTests(unittest.TestCase):

    def test_endpoints_have_explicit_policy(self):
        for endpoint in ("avatar.get_avatar_api", "avatar.upload_avatar_api", "avatar.delete_avatar_api"):
            self.assertIn(endpoint, web_access.ENDPOINT_POLICY)

    def test_employee_cannot_view_other_users_avatar(self):
        with web_app.app.test_request_context("/api/avatar/1"):
            g.current_user = {"user_id": 181, "role": "EMPLOYEE"}
            response, status = web_avatar.get_avatar_api(1)
            self.assertEqual(status, 403)

    def test_upload_requires_login_and_csrf(self):
        client = web_app.app.test_client()
        response = client.post("/api/avatar", json=data_url("image/png", png_bytes(128, 128)))
        self.assertIn(response.status_code, (302, 400, 401, 403))


class RollbackConnection:
    """Ket noi that nhung commit -> rollback: kiem tra SQL ma khong luu gi."""

    def __init__(self, real):
        self.real = real

    def cursor(self):
        return self.real.cursor()

    def commit(self):
        self.real.rollback()

    def rollback(self):
        self.real.rollback()

    def close(self):
        pass


class AvatarDatabaseTests(unittest.TestCase):

    def test_upload_read_delete_roundtrip_without_persisting(self):
        from unittest import mock
        from database.database import get_connection

        real = get_connection()
        real.autocommit = False
        wrapper = RollbackConnection(real)
        image = png_bytes(128, 128)
        try:
            with mock.patch.object(web_avatar, "get_connection", return_value=wrapper), \
                 mock.patch.object(wrapper, "commit", lambda: None):
                with web_app.app.test_request_context("/api/avatar", method="POST", json=data_url("image/png", image)):
                    g.current_user = {"user_id": 1, "username": "admin", "role": "ADMIN"}
                    self.assertEqual(web_avatar.upload_avatar_api().status_code, 200)
                with web_app.app.test_request_context("/api/avatar/1"):
                    g.current_user = {"user_id": 1, "username": "admin", "role": "ADMIN"}
                    response = web_avatar.get_avatar_api(1)
                    self.assertEqual(response.status_code, 200)
                    self.assertEqual(response.get_data(), image)
                    self.assertEqual(response.mimetype, "image/png")
                with web_app.app.test_request_context("/api/avatar", method="DELETE"):
                    g.current_user = {"user_id": 1, "username": "admin", "role": "ADMIN"}
                    self.assertIn("Đã gỡ", web_avatar.delete_avatar_api().get_json()["message"])
        finally:
            real.rollback()
            real.close()

        check = get_connection()
        try:
            count = check.cursor().execute(
                "SELECT COUNT(*) FROM dbo.UserAvatars WHERE UserID = 1"
            ).fetchone()[0]
        finally:
            check.close()
        self.assertEqual(count, 0)


if __name__ == "__main__":
    unittest.main()
