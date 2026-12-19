"""Kiểm thử đơn vị cho mô-đun kiểm chứng toàn vẹn snapshot (`audit.audit_snapshot_integrity`).

Kiểm tra 7 nhóm chức năng: xác thực mode/JSON/SHA-256/UTC, dữ liệu TEST và LIVE mô phỏng,
đối chiếu findings với dữ liệu gốc, kiểm chứng dữ liệu AI & validator, xác thực manifest,
phát hiện chỉnh sửa summary đã băm lại và điều kiện tương thích khi so sánh hai snapshot.
"""

# Allow imports from project root
import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))

import copy
import hashlib
import json
import tempfile
import unittest

from pathlib import Path

from audit import audit_snapshot_integrity as integrity
import security_audit_engine as engine
import validate_ai_structured as validator


class TestSnapshotIntegrityV2(unittest.TestCase):
    """Bộ kiểm thử tính toàn vẹn dữ liệu, manifest SHA-256 và khả năng so sánh snapshot."""

    def setUp(self):
        """Khởi tạo thư mục snapshot tạm với dữ liệu raw, findings, AI và validation đồng bộ."""

        self.temp_dir = tempfile.TemporaryDirectory()

        self.folder = Path(
            self.temp_dir.name
        ) / "run_test_001"

        self.folder.mkdir()

        self.raw_data = {
            "region": "ap-southeast-2",
            "data_type": "SIMULATED_TEST",
            "vpcs": [
                {
                    "VpcId": "vpc-test001",
                    "CidrBlock": "10.0.0.0/16"
                }
            ],
            "security_groups": [
                {
                    "GroupId": "sg-test-ssh",
                    "GroupName": "test-ssh-public",
                    "VpcId": "vpc-test001",
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 22,
                            "ToPort": 22,
                            "IpRanges": [
                                {
                                    "CidrIp": "0.0.0.0/0"
                                }
                            ]
                        }
                    ],
                    "IpPermissionsEgress": []
                }
            ]
        }

        self.findings = engine.audit_security_groups(
            self.raw_data["security_groups"]
        )

        self.findings_bytes = json.dumps(
            self.findings,
            ensure_ascii=False,
            indent=4
        ).encode("utf-8")

        self.findings_sha256 = hashlib.sha256(
            self.findings_bytes
        ).hexdigest()

        self.analyses = []

        for finding in self.findings:

            analysis = {
                ai_field: finding[audit_field]
                for ai_field, audit_field
                in validator.METADATA_FIELDS.items()
            }

            analysis.update({
                "cause": (
                    "Quy tắc SSH cho phép lưu lượng "
                    "đi vào từ mọi địa chỉ IP."
                ),
                "risk": (
                    "Có nguy cơ truy cập trái phép "
                    "nếu dịch vụ SSH có thể truy cập "
                    "từ Internet."
                ),
                "recommendation": (
                    "Giới hạn địa chỉ IP nguồn "
                    "được phép truy cập SSH."
                )
            })

            self.analyses.append(analysis)

        self.ai_data = {
            "schema_version": "2.0",
            "mode": "TEST",
            "model": "test-model",
            "status": "SUCCESS",
            "generated_at_utc":
                "2026-12-08T10:00:00+00:00",
            "input_sha256": self.findings_sha256,
            "total_findings": len(self.findings),
            "total_analyses": len(self.analyses),
            "analyses": self.analyses
        }

        rules = validator.load_ground_truth()

        results = [
            validator.validate_finding(
                analysis,
                finding,
                rules
            )
            for analysis, finding
            in zip(self.analyses, self.findings)
        ]

        passed = sum(
            item["status"] == "PASS"
            for item in results
        )

        reviewed = sum(
            item["status"] == "REVIEW"
            for item in results
        )

        failed = sum(
            item["status"] == "FAIL"
            for item in results
        )

        total = len(self.findings)

        overall_status = (
            "FAIL" if failed
            else "REVIEW" if reviewed or not total
            else "PASS"
        )

        self.validation_data = {
            "schema_version": "2.0",
            "ground_truth_version": "2.0",
            "mode": "TEST",
            "status": "SUCCESS",
            "overall_status": overall_status,
            "validated_at_utc":
                "2026-12-08T10:01:00+00:00",
            "input_sha256": self.findings_sha256,
            "integrity_check": "PASS",
            "total_findings": total,
            "total_analyses": len(self.analyses),
            "pass": passed,
            "review": reviewed,
            "fail": failed,
            "pass_rate": round(
                passed / total * 100,
                2
            ) if total else 0.0,
            "results": results
        }

    def tearDown(self):
        """Dọn dẹp thư mục tạm sau mỗi bài kiểm thử."""

        self.temp_dir.cleanup()

    # ==============================================
    # CAC HAM HO TRO KIEM THU
    # ==============================================

    def write_json(self, name, data):
        """Ghi file JSON UTF-8 vào thư mục snapshot tạm và trả về đường dẫn."""

        path = self.folder / name

        path.write_text(
            json.dumps(
                data,
                ensure_ascii=False,
                indent=4
            ),
            encoding="utf-8"
        )

        return path

    def make_live_data(self):
        """Tạo bản sao dữ liệu thô kèm đầy đủ metadata thu thập cho chế độ LIVE."""

        data = copy.deepcopy(
            self.raw_data
        )

        data.update({
            "schema_version": "2.0",
            "data_type": "LIVE_AWS",
            "account_id": "123456789012",
            "collection_id": "a" * 32,
            "collection_status": "SUCCESS",
            "collection_started_at_utc":
                "2026-12-08T10:00:00+00:00",
            "collected_at":
                "2026-12-08T10:01:00+00:00",
            "scope": {
                "account_id": "123456789012",
                "region": "ap-southeast-2",
                "resource_types": [
                    "VPC",
                    "SECURITY_GROUP"
                ],
                "filters": [],
                "pagination_complete": True,
                "access_mode": "READ_ONLY"
            },
            "resource_counts": {
                "vpcs": 1,
                "security_groups": 1
            }
        })

        return data

    def verify_ai(self):
        """Chạy `integrity.verify_ai_data` với bộ dữ liệu TEST hiện tại."""

        return integrity.verify_ai_data(
            "TEST",
            self.findings,
            self.ai_data,
            self.validation_data,
            self.findings_sha256
        )

    def prepare_snapshot(self):
        """Ghi đầy đủ 6 file snapshot hợp lệ kèm `summary.json` và `manifest_sha256.txt`."""

        self.write_json(
            "aws_network_pipeline_input.json",
            self.raw_data
        )

        (
            self.folder
            / "network_audit_test_results.json"
        ).write_bytes(
            self.findings_bytes
        )

        self.write_json(
            "ai_structured.json",
            self.ai_data
        )

        self.write_json(
            "ai_structured_validation.json",
            self.validation_data
        )

        (
            self.folder
            / "structured_security_report.html"
        ).write_text(
            "<html><body>Test report</body></html>",
            encoding="utf-8"
        )

        summary = integrity.inspect_snapshot_data(
            self.folder,
            "TEST"
        )

        summary.update({
            "run_id": self.folder.name,
            "saved_at_utc":
                "2026-12-08T10:05:00+00:00",
            "snapshot_status": "COMPLETE"
        })

        self.write_json(
            "summary.json",
            summary
        )

        integrity.create_manifest(
            self.folder,
            "TEST"
        )

        return summary

    def make_comparable_pair(self):
        """Tạo cặp summary (old, new) hợp lệ đủ điều kiện để so sánh theo thời gian."""

        old = self.prepare_snapshot()

        new = copy.deepcopy(old)

        new["run_id"] = "run_test_002"

        new["saved_at_utc"] = (
            "2026-12-08T11:00:00+00:00"
        )

        return old, new

    # ==============================================
    # NHOM 1: KIEM TRA CO BAN
    # ==============================================

    def test_01_valid_mode(self):

        integrity.validate_mode("TEST")
        integrity.validate_mode("LIVE")

    def test_02_invalid_mode(self):

        with self.assertRaises(ValueError):

            integrity.validate_mode("INVALID")

    def test_03_canonical_json(self):

        first = {"b": 2, "a": 1}
        second = {"a": 1, "b": 2}

        self.assertEqual(
            integrity.canonical_json(first),
            integrity.canonical_json(second)
        )

    def test_04_missing_json_file(self):

        with self.assertRaises(ValueError):

            integrity.read_json(
                self.folder / "missing.json"
            )

    def test_05_duplicate_json_keys(self):

        path = self.folder / "duplicate.json"

        path.write_text(
            '{"region":"a","region":"b"}',
            encoding="utf-8"
        )

        with self.assertRaises(ValueError):

            integrity.read_json(path)

    def test_06_invalid_json_constant(self):

        path = self.folder / "invalid.json"

        path.write_text(
            '{"score":NaN}',
            encoding="utf-8"
        )

        with self.assertRaises(ValueError):

            integrity.read_json(path)

    def test_07_sha256_file(self):

        path = self.folder / "sample.txt"

        path.write_bytes(b"hello")

        expected = hashlib.sha256(
            b"hello"
        ).hexdigest()

        self.assertEqual(
            integrity.sha256_file(path),
            expected
        )

    def test_08_invalid_utc(self):

        with self.assertRaises(ValueError):

            integrity.parse_utc(
                "2026-12-08T10:00:00+07:00"
            )

    # ==============================================
    # NHOM 2: DU LIEU TEST VA TAI NGUYEN
    # ==============================================

    def test_09_valid_test_data(self):

        result = integrity.validate_raw_data(
            self.raw_data,
            "TEST"
        )

        self.assertEqual(
            result["collection_status"],
            "SIMULATED"
        )

        self.assertEqual(
            result["resource_counts"],
            {
                "vpcs": 1,
                "security_groups": 1
            }
        )

    def test_10_wrong_data_type(self):

        self.raw_data["data_type"] = "LIVE_AWS"

        with self.assertRaises(ValueError):

            integrity.validate_raw_data(
                self.raw_data,
                "TEST"
            )

    def test_11_missing_region(self):

        del self.raw_data["region"]

        with self.assertRaises(ValueError):

            integrity.validate_raw_data(
                self.raw_data,
                "TEST"
            )

    def test_12_duplicate_vpc(self):

        self.raw_data["vpcs"].append(
            copy.deepcopy(
                self.raw_data["vpcs"][0]
            )
        )

        with self.assertRaises(ValueError):

            integrity.validate_raw_data(
                self.raw_data,
                "TEST"
            )

    def test_13_duplicate_security_group(self):

        self.raw_data["security_groups"].append(
            copy.deepcopy(
                self.raw_data["security_groups"][0]
            )
        )

        with self.assertRaises(ValueError):

            integrity.validate_raw_data(
                self.raw_data,
                "TEST"
            )

    def test_14_unknown_vpc(self):

        self.raw_data["security_groups"][0][
            "VpcId"
        ] = "vpc-unknown"

        with self.assertRaises(ValueError):

            integrity.validate_raw_data(
                self.raw_data,
                "TEST"
            )

    def test_15_missing_inbound(self):

        del self.raw_data["security_groups"][0][
            "IpPermissions"
        ]

        with self.assertRaises(ValueError):

            integrity.validate_raw_data(
                self.raw_data,
                "TEST"
            )

    def test_16_missing_test_outbound(self):

        del self.raw_data["security_groups"][0][
            "IpPermissionsEgress"
        ]

        result = integrity.validate_raw_data(
            self.raw_data,
            "TEST"
        )

        self.assertFalse(
            result["outbound_complete"]
        )

        self.assertEqual(
            result["scope"]["directions"],
            ["inbound"]
        )

    def test_17_invalid_port_range(self):

        permission = (
            self.raw_data["security_groups"][0]
            ["IpPermissions"][0]
        )

        permission["FromPort"] = 70000

        with self.assertRaises(ValueError):

            integrity.validate_raw_data(
                self.raw_data,
                "TEST"
            )

    def test_18_invalid_cidr(self):

        permission = (
            self.raw_data["security_groups"][0]
            ["IpPermissions"][0]
        )

        permission["IpRanges"][0][
            "CidrIp"
        ] = "999.0.0.0/24"

        with self.assertRaises(ValueError):

            integrity.validate_raw_data(
                self.raw_data,
                "TEST"
            )

    # ==============================================
    # NHOM 3: DU LIEU LIVE MO PHONG
    # ==============================================

    def test_19_valid_live_data(self):

        result = integrity.validate_raw_data(
            self.make_live_data(),
            "LIVE"
        )

        self.assertEqual(
            result["collection_status"],
            "SUCCESS"
        )

        self.assertEqual(
            result["scope"]["account_id"],
            "123456789012"
        )

        self.assertTrue(
            result["outbound_complete"]
        )

    def test_20_live_collection_failed(self):

        data = self.make_live_data()

        data["collection_status"] = "FAILED"

        with self.assertRaises(ValueError):

            integrity.validate_raw_data(
                data,
                "LIVE"
            )

    def test_21_invalid_account_id(self):

        data = self.make_live_data()

        data["account_id"] = "invalid"

        with self.assertRaises(ValueError):

            integrity.validate_raw_data(
                data,
                "LIVE"
            )

    def test_22_invalid_collection_id(self):

        data = self.make_live_data()

        data["collection_id"] = "invalid"

        with self.assertRaises(ValueError):

            integrity.validate_raw_data(
                data,
                "LIVE"
            )

    def test_23_incomplete_pagination(self):

        data = self.make_live_data()

        data["scope"][
            "pagination_complete"
        ] = False

        with self.assertRaises(ValueError):

            integrity.validate_raw_data(
                data,
                "LIVE"
            )

    def test_24_resource_count_mismatch(self):

        data = self.make_live_data()

        data["resource_counts"][
            "security_groups"
        ] = 100

        with self.assertRaises(ValueError):

            integrity.validate_raw_data(
                data,
                "LIVE"
            )

    def test_25_missing_live_outbound(self):

        data = self.make_live_data()

        del data["security_groups"][0][
            "IpPermissionsEgress"
        ]

        with self.assertRaises(ValueError):

            integrity.validate_raw_data(
                data,
                "LIVE"
            )

    def test_26_live_scope_region_mismatch(self):

        data = self.make_live_data()

        data["scope"]["region"] = "us-east-1"

        with self.assertRaises(ValueError):

            integrity.validate_raw_data(
                data,
                "LIVE"
            )

    def test_27_invalid_collection_time(self):

        data = self.make_live_data()

        data["collected_at"] = (
            "2026-12-08T09:00:00+00:00"
        )

        with self.assertRaises(ValueError):

            integrity.validate_raw_data(
                data,
                "LIVE"
            )

    # ==============================================
    # NHOM 4: KIEM CHUNG FINDINGS
    # ==============================================

    def test_28_valid_findings(self):

        index = integrity.verify_findings(
            self.raw_data,
            self.findings
        )

        self.assertEqual(
            len(index),
            1
        )

    def test_29_modified_finding_id(self):

        self.findings[0]["FindingId"] = "a" * 64

        with self.assertRaises(ValueError):

            integrity.verify_findings(
                self.raw_data,
                self.findings
            )

    def test_30_modified_risk_score(self):

        self.findings[0]["RiskScore"] = 10

        with self.assertRaises(ValueError):

            integrity.verify_findings(
                self.raw_data,
                self.findings
            )

    def test_31_missing_finding(self):

        with self.assertRaises(ValueError):

            integrity.verify_findings(
                self.raw_data,
                []
            )

    def test_32_duplicate_finding(self):

        self.findings.append(
            copy.deepcopy(
                self.findings[0]
            )
        )

        with self.assertRaises(ValueError):

            integrity.verify_findings(
                self.raw_data,
                self.findings
            )

    # ==============================================
    # NHOM 5: KIEM CHUNG AI
    # ==============================================

    def test_33_valid_ai_data(self):

        result = self.verify_ai()

        self.assertEqual(
            result["overall_status"],
            self.validation_data["overall_status"]
        )

    def test_34_ai_hash_mismatch(self):

        self.ai_data[
            "input_sha256"
        ] = "0" * 64

        with self.assertRaises(ValueError):

            self.verify_ai()

    def test_35_modified_ai_metadata(self):

        self.ai_data["analyses"][0][
            "risk_score"
        ] = 10

        with self.assertRaises(ValueError):

            self.verify_ai()

    def test_36_modified_validator_result(self):

        result = self.validation_data[
            "results"
        ][0]

        result["reasons"].append(
            "Fake validation reason"
        )

        with self.assertRaises(ValueError):

            self.verify_ai()

    def test_37_modified_validator_statistics(self):

        self.validation_data["pass"] += 10

        with self.assertRaises(ValueError):

            self.verify_ai()

    def test_38_modified_validator_status(self):

        self.validation_data[
            "overall_status"
        ] = "INVALID"

        with self.assertRaises(ValueError):

            self.verify_ai()

    # ==============================================
    # NHOM 6: SNAPSHOT VA SHA256
    # ==============================================

    def test_39_valid_manifest(self):

        self.prepare_snapshot()

        hashes = integrity.verify_manifest(
            self.folder,
            "TEST"
        )

        self.assertEqual(
            len(hashes),
            6
        )

    def test_40_modified_snapshot_file(self):

        self.prepare_snapshot()

        path = (
            self.folder
            / "ai_structured.json"
        )

        with path.open(
            "a",
            encoding="utf-8"
        ) as file:

            file.write("\n")

        with self.assertRaises(ValueError):

            integrity.verify_manifest(
                self.folder,
                "TEST"
            )

    def test_41_missing_snapshot_file(self):

        self.prepare_snapshot()

        (
            self.folder
            / "ai_structured.json"
        ).unlink()

        with self.assertRaises(ValueError):

            integrity.verify_manifest(
                self.folder,
                "TEST"
            )

    def test_42_unexpected_snapshot_file(self):

        self.prepare_snapshot()

        (
            self.folder / "unexpected.txt"
        ).write_text(
            "unexpected",
            encoding="utf-8"
        )

        with self.assertRaises(ValueError):

            integrity.verify_manifest(
                self.folder,
                "TEST"
            )

    def test_43_duplicate_manifest_entry(self):

        self.prepare_snapshot()

        path = (
            self.folder
            / integrity.MANIFEST_NAME
        )

        content = path.read_text(
            encoding="utf-8"
        )

        first_line = content.splitlines()[0]

        path.write_text(
            content + first_line + "\n",
            encoding="utf-8"
        )

        with self.assertRaises(ValueError):

            integrity.verify_manifest(
                self.folder,
                "TEST"
            )

    def test_44_valid_complete_snapshot(self):

        expected = self.prepare_snapshot()

        actual = integrity.verify_snapshot(
            self.folder,
            "TEST"
        )

        self.assertEqual(
            actual,
            expected
        )

    def test_45_modified_summary_rehashed(self):

        summary = self.prepare_snapshot()

        summary["total_findings"] = 999

        self.write_json(
            "summary.json",
            summary
        )

        integrity.create_manifest(
            self.folder,
            "TEST"
        )

        with self.assertRaises(ValueError):

            integrity.verify_snapshot(
                self.folder,
                "TEST"
            )

    # ==============================================
    # NHOM 7: DIEU KIEN SO SANH
    # ==============================================

    def test_46_valid_comparison(self):

        old, new = self.make_comparable_pair()

        self.assertTrue(
            integrity.verify_comparable(
                old,
                new
            )
        )

    def test_47_different_mode(self):

        old, new = self.make_comparable_pair()

        new["mode"] = "LIVE"

        with self.assertRaises(ValueError):

            integrity.verify_comparable(
                old,
                new
            )

    def test_48_different_scope(self):

        old, new = self.make_comparable_pair()

        new["scope"]["region"] = "us-east-1"

        with self.assertRaises(ValueError):

            integrity.verify_comparable(
                old,
                new
            )

    def test_49_different_algorithm(self):

        old, new = self.make_comparable_pair()

        new["algorithm_fingerprints"][
            "audit_engine"
        ] = "0" * 64

        with self.assertRaises(ValueError):

            integrity.verify_comparable(
                old,
                new
            )

    def test_50_same_run(self):

        old, new = self.make_comparable_pair()

        new["run_id"] = old["run_id"]

        with self.assertRaises(ValueError):

            integrity.verify_comparable(
                old,
                new
            )


if __name__ == "__main__":

    unittest.main(verbosity=2)