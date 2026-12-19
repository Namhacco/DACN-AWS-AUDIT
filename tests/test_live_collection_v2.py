"""Kiểm thử đơn vị cho mô-đun thu thập dữ liệu AWS LIVE (`audit.run_live_audit`).

Sử dụng mock boto3 STS/EC2 để kiểm tra xác định tài khoản AWS, phân trang VPC/Security Group,
tạo `collection_id`, dấu thời gian UTC, phạm vi thu thập `READ_ONLY`, xử lý lỗi AWS/phân trang
dở dang, bảo vệ chống dữ liệu cũ (stale data) và ghi file atomic.
"""

# Allow imports from project root
import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))

import io
import json
import re
import sys
import tempfile
import unittest

from pathlib import Path
from datetime import datetime, timedelta
from contextlib import redirect_stdout
from aws_management import config as aws_config
from unittest.mock import MagicMock, patch

from botocore.exceptions import ClientError

from audit import run_live_audit as collector


class TestLiveCollectionV2(unittest.TestCase):
    """Bộ kiểm thử quy trình thu thập dữ liệu mạng AWS LIVE qua các client boto3 giả lập."""

    def setUp(self):
        """Khởi tạo thư mục tạm và mock AWS Session/STS/EC2 paginator."""

        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        self.root = Path(self.temp.name)

        self.output = (
            self.root / "aws_network_data.json"
        )

        # Collector chi chap nhan tai khoan va identity audit cua du an.
        self.account_id = aws_config.AWS_ACCOUNT_ID

        # Gia lap AWS STS
        self.sts = MagicMock()

        self.sts.get_caller_identity.return_value = {
            "Account": self.account_id,
            "Arn": aws_config.expected_arn("audit")
        }

        # Gia lap AWS EC2
        self.ec2 = MagicMock()

        self.vpc_paginator = MagicMock()
        self.sg_paginator = MagicMock()

        self.vpc_paginator.paginate.return_value = [
            {
                "Vpcs": [
                    {"VpcId": "vpc-test001"}
                ]
            },
            {
                "Vpcs": [
                    {"VpcId": "vpc-test002"}
                ]
            }
        ]

        self.sg_paginator.paginate.return_value = [
            {
                "SecurityGroups": [
                    {
                        "GroupId": "sg-test001",
                        "VpcId": "vpc-test001",
                        "GroupName": "test-web",
                        "IpPermissions": [],
                        "IpPermissionsEgress": []
                    }
                ]
            },
            {
                "SecurityGroups": [
                    {
                        "GroupId": "sg-test002",
                        "VpcId": "vpc-test002",
                        "GroupName": "test-db",
                        "IpPermissions": [],
                        "IpPermissionsEgress": []
                    }
                ]
            }
        ]

        self.ec2.get_paginator.side_effect = {
            "describe_vpcs": self.vpc_paginator,
            "describe_security_groups": self.sg_paginator
        }.__getitem__

        # Gia lap AWS Session
        self.session = MagicMock()

        self.session.client.side_effect = {
            "sts": self.sts,
            "ec2": self.ec2
        }.__getitem__

        session_patch = patch.object(
            collector.boto3,
            "Session",
            return_value=self.session
        )

        self.session_mock = session_patch.start()
        self.addCleanup(session_patch.stop)

        output_patch = patch.object(
            collector,
            "OUTPUT_FILE",
            self.output
        )

        output_patch.start()
        self.addCleanup(output_patch.stop)

        directory_patch = patch.object(
            collector,
            "OUTPUT_DIR",
            self.root
        )

        directory_patch.start()
        self.addCleanup(directory_patch.stop)

    # ==================================================
    # HAM HO TRO
    # ==================================================

    def collect(self):
        """Chạy `collector.collect_live_data()` (ẩn stdout) và trả về kết quả thu thập."""

        with redirect_stdout(io.StringIO()):

            return collector.collect_live_data()

    def read_output(self):
        """Đọc file JSON kết quả `aws_network_data.json` từ thư mục tạm."""

        return json.loads(
            self.output.read_text(
                encoding="utf-8"
            )
        )

    def aws_error(self, operation):
        """Tạo ngoại lệ botocore `ClientError` (AccessDenied) giả lập lỗi từ AWS API."""

        return ClientError(
            {
                "Error": {
                    "Code": "AccessDenied",
                    "Message": "Simulated AWS error"
                }
            },
            operation
        )

    # ==================================================
    # NHOM 1 - THU THAP VA XAC DINH TAI KHOAN
    # ==================================================

    def test_01_successful_collection(self):

        data = self.collect()

        self.assertTrue(self.output.is_file())

        self.assertEqual(
            data["data_type"],
            "LIVE_AWS"
        )

        self.assertEqual(
            len(data["vpcs"]),
            2
        )

        self.assertEqual(
            len(data["security_groups"]),
            2
        )

        self.session_mock.assert_called_once_with(
            profile_name=aws_config.AWS_AUDIT_PROFILE,
            region_name=collector.REGION
        )

    def test_02_valid_account_id(self):

        data = self.collect()

        self.assertEqual(
            data["account_id"],
            self.account_id
        )

        self.sts.get_caller_identity.assert_called_once()

    def test_03_invalid_account_id(self):

        self.sts.get_caller_identity.return_value = {
            "Account": "invalid-account"
        }

        with self.assertRaises(ValueError):
            self.collect()

        self.assertFalse(self.output.exists())

    def test_03b_wrong_account_or_identity_rejected(self):

        for identity in (
            {"Account": "068265220014",
             "Arn": "arn:aws:iam::068265220014:user/aws-network-monitor"},
            {"Account": aws_config.AWS_ACCOUNT_ID,
             "Arn": aws_config.expected_arn("remediation")}
        ):
            with self.subTest(identity=identity["Arn"]):
                self.sts.get_caller_identity.return_value = identity

                with self.assertRaises(ValueError):
                    self.collect()

                self.assertFalse(self.output.exists())

    def test_04_missing_account_id(self):

        self.sts.get_caller_identity.return_value = {}

        with self.assertRaises(ValueError):
            self.collect()

        self.assertFalse(self.output.exists())

    # ==================================================
    # NHOM 2 - PHAN TRANG VA DU LIEU TAI NGUYEN
    # ==================================================

    def test_05_vpc_pagination(self):

        data = self.collect()

        ids = [
            item["VpcId"]
            for item in data["vpcs"]
        ]

        self.assertEqual(
            ids,
            ["vpc-test001", "vpc-test002"]
        )

        self.vpc_paginator.paginate.assert_called_once_with()

    def test_06_security_group_pagination(self):

        data = self.collect()

        ids = [
            item["GroupId"]
            for item in data["security_groups"]
        ]

        self.assertEqual(
            ids,
            ["sg-test001", "sg-test002"]
        )

        self.sg_paginator.paginate.assert_called_once_with()

    def test_07_empty_resources(self):

        self.vpc_paginator.paginate.return_value = [
            {"Vpcs": []}
        ]

        self.sg_paginator.paginate.return_value = [
            {"SecurityGroups": []}
        ]

        data = self.collect()

        self.assertEqual(data["vpcs"], [])

        self.assertEqual(
            data["security_groups"],
            []
        )

        self.assertEqual(
            data["resource_counts"],
            {
                "vpcs": 0,
                "security_groups": 0
            }
        )

    def test_08_missing_result_key(self):

        self.vpc_paginator.paginate.return_value = [
            {"InvalidKey": []}
        ]

        with self.assertRaises(ValueError):
            self.collect()

        self.assertFalse(self.output.exists())

    def test_09_invalid_resource_list(self):

        self.vpc_paginator.paginate.return_value = [
            {"Vpcs": "invalid"}
        ]

        with self.assertRaises(ValueError):
            self.collect()

        self.assertFalse(self.output.exists())

    def test_10_invalid_resource_item(self):

        self.vpc_paginator.paginate.return_value = [
            {"Vpcs": ["invalid-resource"]}
        ]

        with self.assertRaises(ValueError):
            self.collect()

        self.assertFalse(self.output.exists())

    def test_11_missing_vpc_id(self):

        self.vpc_paginator.paginate.return_value = [
            {"Vpcs": [{}]}
        ]

        with self.assertRaises(ValueError):
            self.collect()

        self.assertFalse(self.output.exists())

    def test_12_missing_security_group_id(self):

        self.sg_paginator.paginate.return_value = [
            {"SecurityGroups": [{}]}
        ]

        with self.assertRaises(ValueError):
            self.collect()

        self.assertFalse(self.output.exists())

    def test_13_duplicate_resource_id(self):

        self.vpc_paginator.paginate.return_value = [
            {
                "Vpcs": [
                    {"VpcId": "vpc-duplicate"}
                ]
            },
            {
                "Vpcs": [
                    {"VpcId": "vpc-duplicate"}
                ]
            }
        ]

        with self.assertRaisesRegex(
            ValueError,
            "Trùng định danh tài nguyên"
        ):
            self.collect()

        self.assertFalse(self.output.exists())

    # ==================================================
    # NHOM 3 - METADATA VA PHAM VI KIEM TOAN
    # ==================================================

    def test_14_collection_id(self):

        first = self.collect()

        second = self.collect()

        self.assertRegex(
            first["collection_id"],
            r"^[0-9a-f]{32}$"
        )

        self.assertRegex(
            second["collection_id"],
            r"^[0-9a-f]{32}$"
        )

        self.assertNotEqual(
            first["collection_id"],
            second["collection_id"]
        )

    def test_15_schema_version(self):

        data = self.collect()

        self.assertEqual(
            data["schema_version"],
            "2.0"
        )

    def test_16_utc_timestamps(self):

        data = self.collect()

        started = datetime.fromisoformat(
            data["collection_started_at_utc"]
        )

        finished = datetime.fromisoformat(
            data["collected_at"]
        )

        self.assertEqual(
            started.utcoffset(),
            timedelta(0)
        )

        self.assertEqual(
            finished.utcoffset(),
            timedelta(0)
        )

        self.assertLessEqual(
            started,
            finished
        )

    def test_17_collection_scope(self):

        data = self.collect()

        scope = data["scope"]

        self.assertEqual(
            scope["account_id"],
            self.account_id
        )

        self.assertEqual(
            scope["region"],
            collector.REGION
        )

        self.assertEqual(
            data["region"],
            scope["region"]
        )

        self.assertEqual(
            scope["resource_types"],
            ["VPC", "SECURITY_GROUP"]
        )

        self.assertEqual(
            scope["filters"],
            []
        )

        self.assertIs(
            scope["pagination_complete"],
            True
        )

        self.assertEqual(
            scope["access_mode"],
            "READ_ONLY"
        )

    def test_18_resource_counts(self):

        data = self.collect()

        self.assertEqual(
            data["resource_counts"]["vpcs"],
            len(data["vpcs"])
        )

        self.assertEqual(
            data["resource_counts"]["security_groups"],
            len(data["security_groups"])
        )

    def test_19_collection_status(self):

        data = self.collect()

        self.assertEqual(
            data["collection_status"],
            "SUCCESS"
        )

    def test_20_json_output_consistency(self):

        data = self.collect()

        saved = self.read_output()

        self.assertEqual(
            data,
            saved
        )

        self.assertEqual(
            list(self.root.glob("*.tmp")),
            []
        )

    # ==================================================
    # NHOM 4 - XU LY LOI AWS
    # ==================================================

    def test_21_sts_failure(self):

        self.sts.get_caller_identity.side_effect = (
            self.aws_error("GetCallerIdentity")
        )

        with self.assertRaises(ClientError):
            self.collect()

        self.assertFalse(self.output.exists())

        self.ec2.get_paginator.assert_not_called()

    def test_22_ec2_failure(self):

        self.ec2.get_paginator.side_effect = (
            self.aws_error("DescribeVpcs")
        )

        with self.assertRaises(ClientError):
            self.collect()

        self.assertFalse(self.output.exists())

    def test_23_partial_pagination_failure(self):

        def broken_pages():

            yield {
                "SecurityGroups": [
                    {"GroupId": "sg-partial"}
                ]
            }

            raise self.aws_error(
                "DescribeSecurityGroups"
            )

        self.sg_paginator.paginate.return_value = (
            broken_pages()
        )

        with self.assertRaises(ClientError):
            self.collect()

        self.assertFalse(self.output.exists())

        self.assertEqual(
            list(self.root.glob("*.tmp")),
            []
        )

    # ==================================================
    # NHOM 5 - BAO VE DU LIEU VA GHI FILE
    # ==================================================

    def test_24_stale_data_protection(self):

        self.output.write_text(
            '{"collection_status": "OLD_DATA"}',
            encoding="utf-8"
        )

        self.assertTrue(self.output.exists())

        self.sts.get_caller_identity.side_effect = (
            self.aws_error("GetCallerIdentity")
        )

        with self.assertRaises(ClientError):
            self.collect()

        self.assertFalse(self.output.exists())

    def test_25_atomic_write_failure(self):

        with patch.object(
            Path,
            "replace",
            side_effect=OSError(
                "Simulated write failure"
            )
        ):

            with self.assertRaises(OSError):
                self.collect()

        self.assertFalse(self.output.exists())

        self.assertEqual(
            list(self.root.glob("*.tmp")),
            []
        )


if __name__ == "__main__":

    unittest.main(
        verbosity=2
    )