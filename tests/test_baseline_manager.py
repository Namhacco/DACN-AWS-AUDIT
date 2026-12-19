# Unit Test cho Baseline Manager.
# Su dung Fixture co dinh, khong ket noi AWS.

import json
import hashlib
import unittest

from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from baseline.baseline_manager import (
    BaselineManager,
    BaselineError
)


FIXTURE_PATH = (
    Path(__file__).resolve().parent /
    "fixtures" / "baseline" /
    "security_group_collection.json"
)

# 2026-12-20: fixture cap nhat identity/profile sang Audit identity cua DACN
# (dacn-limited-user / aws-audit), thay cho aws-network-auditor / default.
FIXTURE_SHA256 = (
    "2921d3c0172b13db7f4b8647082130f3"
    "d30d0b2bf19a1e1abd38d60f18ad0fab"
)


class TestBaselineManager(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        payload = FIXTURE_PATH.read_bytes()

        actual_hash = hashlib.sha256(
            payload
        ).hexdigest()

        if actual_hash != FIXTURE_SHA256:
            raise AssertionError(
                "Fixture SHA256 mismatch"
            )

        cls.fixture = json.loads(
            payload.decode("utf-8")
        )

    def setUp(self):

        # Chan tao AWS Session trong Unit Test.
        self.aws_patch = patch(
            "boto3.Session",
            side_effect=AssertionError(
                "AWS Session forbidden in Unit Test"
            )
        )

        self.aws_session = self.aws_patch.start()

        self.addCleanup(self.aws_patch.stop)
        self.addCleanup(
            self.aws_session.assert_not_called
        )

        self.manager = BaselineManager()

        self.collection = deepcopy(self.fixture)

        self.inbound = next(
            rule for rule in self.collection["raw_rules"]
            if rule["IsEgress"] is False
        )

        self.outbound = next(
            rule for rule in self.collection["raw_rules"]
            if rule["IsEgress"] is True
        )

    def make_rule(self, **changes):

        rule = deepcopy(self.inbound)
        rule.update(changes)

        return rule

    # ======================================
    # GROUP A: FIXTURE AND COLLECTION DATA
    # ======================================

    def test_01_fixture_scope(self):

        self.assertEqual(
            self.collection["account_id"],
            "326204937233"
        )

        self.assertEqual(
            self.collection["region"],
            "ap-southeast-2"
        )

        self.assertEqual(
            self.collection["resource_id"],
            "sg-087e28661b6edf339"
        )

        self.assertEqual(
            self.collection["collection_mode"],
            "LIVE_AWS"
        )

    def test_02_fixture_rule_counts(self):

        self.assertEqual(
            self.collection["total_rules"], 2
        )

        self.assertEqual(
            self.collection["inbound_count"], 1
        )

        self.assertEqual(
            self.collection["outbound_count"], 1
        )

        self.assertEqual(
            len(self.collection["raw_rules"]), 2
        )

    def test_03_normalize_inbound(self):

        rule = self.manager.normalize_rule(
            self.inbound
        )

        self.assertEqual(rule["direction"], "INBOUND")
        self.assertEqual(rule["protocol"], "tcp")
        self.assertEqual(rule["from_port"], 1443)
        self.assertEqual(rule["to_port"], 1443)
        self.assertEqual(rule["target_type"], "CIDR_IPV4")
        self.assertEqual(rule["target_value"], "10.0.1.0/24")

    def test_04_normalize_outbound(self):

        rule = self.manager.normalize_rule(
            self.outbound
        )

        self.assertEqual(rule["direction"], "OUTBOUND")
        self.assertEqual(rule["protocol"], "tcp")
        self.assertEqual(rule["from_port"], 1443)
        self.assertEqual(rule["to_port"], 1443)
        self.assertEqual(rule["target_value"], "10.0.1.0/24")

    def test_05_original_collection_unchanged(self):

        original = deepcopy(self.collection)

        self.manager.normalize_rules(
            self.collection["raw_rules"]
        )

        self.assertEqual(
            self.collection, original
        )

    # ======================================
    # GROUP B: PROTOCOL NORMALIZATION
    # ======================================

    def test_06_tcp_alias(self):

        rule = self.manager.normalize_rule(
            self.make_rule(IpProtocol="6")
        )

        self.assertEqual(rule["protocol"], "tcp")

    def test_07_udp_alias(self):

        rule = self.manager.normalize_rule(
            self.make_rule(IpProtocol="17")
        )

        self.assertEqual(rule["protocol"], "udp")

    def test_08_icmp_alias(self):

        rule = self.manager.normalize_rule(
            self.make_rule(
                IpProtocol="1",
                FromPort=8,
                ToPort=0
            )
        )

        self.assertEqual(rule["protocol"], "icmp")

    def test_09_icmpv6_alias(self):

        raw = self.make_rule(
            IpProtocol="58",
            FromPort=128,
            ToPort=0,
            CidrIpv6="2001:db8::/64"
        )

        raw.pop("CidrIpv4")

        rule = self.manager.normalize_rule(raw)

        self.assertEqual(rule["protocol"], "icmpv6")

    def test_10_all_protocol(self):

        raw = self.make_rule(IpProtocol="-1")

        raw.pop("FromPort")
        raw.pop("ToPort")

        rule = self.manager.normalize_rule(raw)

        self.assertEqual(rule["protocol"], "-1")
        self.assertIsNone(rule["from_port"])
        self.assertIsNone(rule["to_port"])

    def test_11_icmp_all_types_codes(self):

        rule = self.manager.normalize_rule(
            self.make_rule(
                IpProtocol="icmp",
                FromPort=-1,
                ToPort=-1
            )
        )

        self.assertEqual(rule["from_port"], -1)
        self.assertEqual(rule["to_port"], -1)

    def test_12_icmpv6_omitted_ports(self):

        raw = self.make_rule(
            IpProtocol="icmpv6",
            CidrIpv6="2001:db8::/64"
        )

        raw.pop("CidrIpv4")
        raw.pop("FromPort")
        raw.pop("ToPort")

        rule = self.manager.normalize_rule(raw)

        self.assertEqual(rule["protocol"], "icmpv6")

    # ======================================
    # GROUP C: TARGET NORMALIZATION
    # ======================================

    def test_13_canonical_ipv4(self):

        rule = self.manager.normalize_rule(
            self.make_rule(
                CidrIpv4="10.0.1.25/24"
            )
        )

        self.assertEqual(
            rule["target_value"],
            "10.0.1.0/24"
        )

    def test_14_canonical_ipv6(self):

        raw = self.make_rule(
            CidrIpv6="2001:0db8:0000:0000::1/64"
        )

        raw.pop("CidrIpv4")

        rule = self.manager.normalize_rule(raw)

        self.assertEqual(rule["target_type"], "CIDR_IPV6")

        self.assertEqual(
            rule["target_value"],
            "2001:db8::/64"
        )

    def test_15_security_group_reference(self):

        raw = self.make_rule(
            ReferencedGroupInfo={
                "GroupId": "sg-0fe73afdcd56e68f2",
                "UserId": "326204937233"
            }
        )

        raw.pop("CidrIpv4")

        rule = self.manager.normalize_rule(raw)

        self.assertEqual(
            rule["target_type"], "SECURITY_GROUP"
        )

        self.assertEqual(
            rule["target_value"],
            "sg-0fe73afdcd56e68f2"
        )

    def test_16_prefix_list_reference(self):

        raw = self.make_rule(
            PrefixListId="pl-0123456789abcdef0"
        )

        raw.pop("CidrIpv4")

        rule = self.manager.normalize_rule(raw)

        self.assertEqual(
            rule["target_type"], "PREFIX_LIST"
        )

        self.assertEqual(
            rule["target_value"],
            "pl-0123456789abcdef0"
        )

    def test_17_missing_description(self):

        raw = self.make_rule()

        raw.pop("Description", None)

        rule = self.manager.normalize_rule(raw)

        self.assertIn(
            rule.get("description"),
            (None, "")
        )

    # ======================================
    # GROUP D: INVALID INPUT REJECTION
    # ======================================

    def test_18_invalid_direction(self):

        with self.assertRaises(BaselineError):

            self.manager.normalize_rule(
                self.make_rule(IsEgress="INVALID")
            )

    def test_19_unsupported_protocol(self):

        with self.assertRaises(BaselineError):

            self.manager.normalize_rule(
                self.make_rule(IpProtocol="invalid")
            )

    def test_20_port_exceeds_maximum(self):

        with self.assertRaises(BaselineError):

            self.manager.normalize_rule(
                self.make_rule(ToPort=65536)
            )

    def test_21_reversed_port_range(self):

        with self.assertRaises(BaselineError):

            self.manager.normalize_rule(
                self.make_rule(
                    FromPort=2000,
                    ToPort=1000
                )
            )

    def test_22_boolean_port(self):

        with self.assertRaises(BaselineError):

            self.manager.normalize_rule(
                self.make_rule(FromPort=True)
            )

    def test_23_missing_tcp_port(self):

        raw = self.make_rule()
        raw.pop("FromPort")

        with self.assertRaises(BaselineError):

            self.manager.normalize_rule(raw)

    def test_24_invalid_ipv4(self):

        with self.assertRaises(BaselineError):

            self.manager.normalize_rule(
                self.make_rule(
                    CidrIpv4="999.0.0.0/24"
                )
            )

    def test_25_cidr_family_mismatch(self):

        with self.assertRaises(BaselineError):

            self.manager.normalize_rule(
                self.make_rule(
                    CidrIpv4="2001:db8::/64"
                )
            )

    def test_26_missing_cidr_prefix(self):

        with self.assertRaises(BaselineError):

            self.manager.normalize_rule(
                self.make_rule(
                    CidrIpv4="10.0.1.25"
                )
            )

    def test_27_multiple_targets(self):

        with self.assertRaises(BaselineError):

            self.manager.normalize_rule(
                self.make_rule(
                    CidrIpv6="2001:db8::/64"
                )
            )

    def test_28_missing_target(self):

        raw = self.make_rule()
        raw.pop("CidrIpv4")

        with self.assertRaises(BaselineError):

            self.manager.normalize_rule(raw)

    def test_29_invalid_aws_rule_id(self):

        with self.assertRaises(BaselineError):

            self.manager.normalize_rule(
                self.make_rule(
                    SecurityGroupRuleId="invalid-id"
                )
            )

    def test_30_invalid_icmp_type(self):

        with self.assertRaises(BaselineError):

            self.manager.normalize_rule(
                self.make_rule(
                    IpProtocol="icmp",
                    FromPort=256,
                    ToPort=0
                )
            )

    # ======================================
    # GROUP E: RULE IDENTITY AND ORDER
    # ======================================

    def test_31_identity_ignores_metadata(self):

        original = self.manager.normalize_rule(
            self.inbound
        )

        modified = deepcopy(original)

        modified["description"] = "Changed description"

        modified["aws_rule_id"] = (
            "sgr-0123456789abcdef0"
        )

        self.assertEqual(
            self.manager.rule_identity(original),
            self.manager.rule_identity(modified)
        )

    def test_32_identity_detects_port_change(self):

        original = self.manager.normalize_rule(
            self.inbound
        )

        modified = deepcopy(original)

        modified["from_port"] = 2443
        modified["to_port"] = 2443

        self.assertNotEqual(
            self.manager.rule_identity(original),
            self.manager.rule_identity(modified)
        )

    def test_33_deterministic_rule_order(self):

        raw = self.collection["raw_rules"]

        first = self.manager.normalize_rules(raw)

        second = self.manager.normalize_rules(
            list(reversed(raw))
        )

        self.assertEqual(first, second)

    def test_34_duplicate_semantic_rule(self):

        duplicate = self.make_rule(
            SecurityGroupRuleId="sgr-0123456789abcdef0"
        )

        with self.assertRaises(BaselineError):

            self.manager.normalize_rules([
                self.inbound,
                duplicate
            ])

    def test_35_duplicate_aws_rule_id(self):

        duplicate = self.make_rule(
            FromPort=2443,
            ToPort=2443
        )

        with self.assertRaises(BaselineError):

            self.manager.normalize_rules([
                self.inbound,
                duplicate
            ])



    # ======================================
    # GROUP F: DRAFT CREATION
    # ======================================

    def make_draft(self):
        return self.manager.create_draft(
            self.collection,
            "DACN-UNIT-TEST-BASELINE",
            "test-admin"
        )

    def test_36_draft_created(self):
        draft = self.make_draft()
        self.assertIsInstance(draft, dict)

    def test_37_valid_baseline_uuid(self):
        from uuid import UUID

        draft = self.make_draft()
        self.assertEqual(
            str(UUID(draft["baseline_id"])),
            draft["baseline_id"]
        )

    def test_38_schema_version(self):
        self.assertEqual(
            self.make_draft()["schema_version"], "1.0"
        )

    def test_39_initial_version(self):
        self.assertEqual(
            self.make_draft()["version"], 1
        )

    def test_40_initial_previous_version(self):
        self.assertIsNone(
            self.make_draft()["previous_version"]
        )

    def test_41_baseline_name(self):
        self.assertEqual(
            self.make_draft()["baseline_name"],
            "DACN-UNIT-TEST-BASELINE"
        )

    def test_42_baseline_creator(self):
        self.assertEqual(
            self.make_draft()["created_by"],
            "test-admin"
        )

    def test_43_creation_timestamp(self):
        from datetime import datetime, timezone

        value = self.make_draft()["created_at"]
        timestamp = datetime.fromisoformat(value)

        self.assertIsNotNone(timestamp.tzinfo)
        self.assertLessEqual(
            timestamp,
            datetime.now(timezone.utc)
        )

    def test_44_normalized_draft_rules(self):
        draft = self.make_draft()

        expected = self.manager.normalize_rules(
            self.collection["raw_rules"]
        )

        self.assertEqual(draft["rules"], expected)

    def test_45_unique_baseline_ids(self):
        self.assertNotEqual(
            self.make_draft()["baseline_id"],
            self.make_draft()["baseline_id"]
        )

    # ======================================
    # GROUP G: AWS SCOPE VALIDATION
    # ======================================

    def reject_collection_change(self, field, value):
        self.collection[field] = value

        with self.assertRaises(BaselineError):
            self.make_draft()

    def test_46_reject_wrong_account(self):
        self.reject_collection_change(
            "account_id", "000000000000"
        )

    def test_47_reject_wrong_region(self):
        self.reject_collection_change(
            "region", "us-east-1"
        )

    def test_48_reject_wrong_identity(self):
        self.reject_collection_change(
            "identity_arn",
            "arn:aws:iam::326204937233:user/invalid"
        )

    def test_49_reject_wrong_profile(self):
        self.reject_collection_change(
            "profile", "dacn-limited"
        )

    def test_50_reject_wrong_security_group(self):
        self.reject_collection_change(
            "resource_id", "sg-0123456789abcdef0"
        )

    def test_51_reject_wrong_vpc(self):
        self.reject_collection_change(
            "vpc_id", "vpc-0123456789abcdef0"
        )

    def test_52_reject_wrong_resource_name(self):
        self.reject_collection_change(
            "resource_name", "invalid-security-group"
        )

    def test_53_reject_wrong_resource_type(self):
        self.reject_collection_change(
            "resource_type", "EC2_INSTANCE"
        )

    def test_54_reject_wrong_collection_mode(self):
        self.reject_collection_change(
            "collection_mode", "TEST"
        )

    def test_55_reject_wrong_manager_version(self):
        self.reject_collection_change(
            "manager_version", "99.0"
        )

    # ======================================
    # GROUP H: DRAFT SAFETY
    # ======================================

    def test_56_default_draft_status(self):
        self.assertEqual(
            self.make_draft()["status"], "DRAFT"
        )

    def test_57_auto_remediation_disabled(self):
        self.assertIs(
            self.make_draft()["auto_remediation"],
            False
        )

    def test_58_no_approval_information(self):
        draft = self.make_draft()

        self.assertIsNone(draft["approved_by"])
        self.assertIsNone(draft["approved_at"])

    def test_59_reject_non_lab_environment(self):
        self.collection["tags"]["Environment"] = (
            "Production"
        )

        with self.assertRaises(BaselineError):
            self.make_draft()

    def test_60_reject_attached_interfaces(self):
        self.collection["attached_interface_count"] = 1

        self.collection["attached_interfaces"] = [
            {"NetworkInterfaceId": "eni-0123456789abcdef0"}
        ]

        with self.assertRaises(BaselineError):
            self.make_draft()

    # ======================================
    # GROUP I: SHA256 INTEGRITY
    # ======================================

    def test_61_valid_draft_schema(self):
        draft = self.make_draft()

        self.manager.validate_schema(draft)

        self.assertTrue(
            self.manager.verify_content_hash(draft)
        )

    def test_62_hash_length(self):
        self.assertEqual(
            len(self.make_draft()["content_sha256"]),
            64
        )

    def test_63_hash_hexadecimal_format(self):
        self.assertRegex(
            self.make_draft()["content_sha256"],
            r"^[0-9a-f]{64}$"
        )

    def test_64_hash_not_placeholder(self):
        self.assertNotEqual(
            self.make_draft()["content_sha256"],
            "0" * 64
        )

    def test_65_generated_hash_verification(self):
        self.assertTrue(
            self.manager.verify_content_hash(
                self.make_draft()
            )
        )

    def test_66_canonical_output_bytes(self):
        canonical = self.manager.canonicalize_baseline(
            self.make_draft()
        )

        self.assertIsInstance(canonical, bytes)

    def test_67_independent_sha256(self):
        draft = self.make_draft()

        canonical = self.manager.canonicalize_baseline(
            draft
        )

        expected = hashlib.sha256(canonical).hexdigest()

        self.assertEqual(
            draft["content_sha256"], expected
        )

    def test_68_deterministic_hash(self):
        draft = self.make_draft()

        first = self.manager.calculate_content_hash(draft)
        second = self.manager.calculate_content_hash(draft)

        self.assertEqual(first, second)

    def test_69_json_field_order_independent(self):
        draft = self.make_draft()

        reordered = dict(
            reversed(list(draft.items()))
        )

        self.assertEqual(
            self.manager.calculate_content_hash(draft),
            self.manager.calculate_content_hash(reordered)
        )

    def test_70_rule_order_independent(self):
        draft = self.make_draft()
        reordered = deepcopy(draft)

        reordered["rules"].reverse()

        self.assertEqual(
            self.manager.calculate_content_hash(draft),
            self.manager.calculate_content_hash(reordered)
        )

    # ======================================
    # GROUP J: TAMPERING DETECTION
    # ======================================

    def assert_invalid_hash(self, draft):
        try:
            result = self.manager.verify_content_hash(
                draft
            )
        except BaselineError:
            return

        self.assertIs(result, False)

    def test_71_detect_changed_port(self):
        draft = self.make_draft()

        draft["rules"][0]["from_port"] = 2443
        draft["rules"][0]["to_port"] = 2443

        self.assert_invalid_hash(draft)

    def test_72_detect_changed_cidr(self):
        draft = self.make_draft()

        draft["rules"][0]["target_value"] = "0.0.0.0/0"

        self.assert_invalid_hash(draft)

    def test_73_detect_changed_protocol(self):
        draft = self.make_draft()

        draft["rules"][0]["protocol"] = "udp"

        self.assert_invalid_hash(draft)

    def test_74_detect_changed_description(self):
        draft = self.make_draft()

        draft["rules"][0]["description"] = "Modified"

        self.assert_invalid_hash(draft)

    def test_75_detect_removed_rule(self):
        draft = self.make_draft()

        draft["rules"].pop()

        self.assert_invalid_hash(draft)

    def test_76_detect_changed_account(self):
        draft = self.make_draft()

        draft["account_id"] = "000000000000"

        self.assert_invalid_hash(draft)

    def test_77_detect_changed_creator(self):
        draft = self.make_draft()

        draft["created_by"] = "unauthorized-user"

        self.assert_invalid_hash(draft)

    def test_78_detect_changed_auto_remediation(self):
        draft = self.make_draft()

        draft["auto_remediation"] = True

        self.assert_invalid_hash(draft)

    def test_79_reject_placeholder_hash(self):
        draft = self.make_draft()

        draft["content_sha256"] = "0" * 64

        self.assert_invalid_hash(draft)

    def test_80_original_data_unchanged(self):
        original = deepcopy(self.collection)

        draft = self.make_draft()
        original_draft = deepcopy(draft)

        self.manager.canonicalize_baseline(draft)
        self.manager.calculate_content_hash(draft)
        self.manager.verify_content_hash(draft)

        self.assertEqual(self.collection, original)
        self.assertEqual(draft, original_draft)



    # ======================================
    # STORAGE AND VERSION TEST HELPERS
    # ======================================

    def make_storage(self):

        import tempfile

        temporary = tempfile.TemporaryDirectory(
            prefix="baseline_unit_test_"
        )

        self.addCleanup(temporary.cleanup)

        return Path(temporary.name)

    def make_saved_draft(self):

        storage = self.make_storage()

        draft = self.make_draft()

        path = self.manager.save_baseline(
            draft, storage
        )

        return storage, draft, path

    def make_next_draft(self, draft, storage, port):

        rules = deepcopy(draft["rules"])

        for rule in rules:

            if rule["direction"] == "INBOUND":

                rule["from_port"] = port
                rule["to_port"] = port

        return self.manager.create_next_version(
            draft["baseline_id"],
            rules,
            "test-admin",
            storage
        )

    def make_version_chain(self):

        storage, v1, path1 = self.make_saved_draft()

        v2 = self.make_next_draft(
            v1, storage, 2443
        )

        path2 = self.manager.save_baseline(
            v2, storage
        )

        v3 = self.make_next_draft(
            v2, storage, 3443
        )

        path3 = self.manager.save_baseline(
            v3, storage
        )

        return (
            storage,
            [v1, v2, v3],
            [path1, path2, path3]
        )

    # ======================================
    # GROUP K: BASELINE STORAGE
    # ======================================

    def test_81_valid_storage_baseline(self):

        draft = self.make_draft()

        self.manager.validate_storage_baseline(
            draft
        )

        self.assertTrue(
            self.manager.verify_content_hash(draft)
        )

    def test_82_save_baseline_file(self):

        storage, draft, path = self.make_saved_draft()

        self.assertTrue(path.is_file())

    def test_83_saved_file_is_json(self):

        storage, draft, path = self.make_saved_draft()

        saved = json.loads(
            path.read_text(encoding="utf-8")
        )

        self.assertEqual(saved, draft)

    def test_84_correct_storage_directory(self):

        storage, draft, path = self.make_saved_draft()

        self.assertEqual(
            path.parent.resolve(),
            storage.resolve()
        )

    def test_85_correct_baseline_filename(self):

        storage, draft, path = self.make_saved_draft()

        expected = self.manager.get_baseline_path(
            draft["baseline_id"],
            1,
            storage
        )

        self.assertEqual(path, expected)

        self.assertIn(
            draft["baseline_id"],
            path.name
        )

        self.assertEqual(path.suffix, ".json")

    def test_86_load_saved_baseline(self):

        storage, draft, path = self.make_saved_draft()

        loaded = self.manager.load_baseline(
            draft["baseline_id"],
            1,
            storage
        )

        self.assertEqual(loaded, draft)

    def test_87_loaded_baseline_hash(self):

        storage, draft, path = self.make_saved_draft()

        loaded = self.manager.load_baseline(
            draft["baseline_id"],
            1,
            storage
        )

        self.assertTrue(
            self.manager.verify_content_hash(loaded)
        )

    def test_88_independent_manager_load(self):

        storage, draft, path = self.make_saved_draft()

        reader = BaselineManager()

        loaded = reader.load_baseline(
            draft["baseline_id"],
            1,
            storage
        )

        self.assertEqual(loaded, draft)

    def test_89_reject_duplicate_save(self):

        storage, draft, path = self.make_saved_draft()

        original = path.read_bytes()

        with self.assertRaises(BaselineError):

            self.manager.save_baseline(
                draft, storage
            )

        self.assertEqual(
            path.read_bytes(), original
        )

    def test_90_no_temporary_file_residue(self):

        storage, draft, path = self.make_saved_draft()

        self.assertEqual(
            list(storage.rglob("*.tmp")),
            []
        )

    # ======================================
    # GROUP L: STORAGE INPUT VALIDATION
    # ======================================

    def test_91_reject_path_traversal(self):

        storage = self.make_storage()

        with self.assertRaises(BaselineError):

            self.manager.get_baseline_path(
                "../invalid",
                1,
                storage
            )

    def test_92_reject_invalid_uuid(self):

        storage = self.make_storage()

        with self.assertRaises(BaselineError):

            self.manager.get_baseline_path(
                "invalid-baseline-id",
                1,
                storage
            )

    def test_93_reject_zero_version(self):

        storage = self.make_storage()
        draft = self.make_draft()

        with self.assertRaises(BaselineError):

            self.manager.get_baseline_path(
                draft["baseline_id"],
                0,
                storage
            )

    def test_94_reject_negative_version(self):

        storage = self.make_storage()
        draft = self.make_draft()

        with self.assertRaises(BaselineError):

            self.manager.get_baseline_path(
                draft["baseline_id"],
                -1,
                storage
            )

    def test_95_reject_boolean_version(self):

        storage = self.make_storage()
        draft = self.make_draft()

        with self.assertRaises(BaselineError):

            self.manager.get_baseline_path(
                draft["baseline_id"],
                True,
                storage
            )

    def test_96_reject_missing_baseline(self):

        storage = self.make_storage()
        draft = self.make_draft()

        with self.assertRaises(BaselineError):

            self.manager.load_baseline(
                draft["baseline_id"],
                1,
                storage
            )

    def test_97_reject_tampered_baseline_save(self):

        storage = self.make_storage()
        draft = self.make_draft()

        draft["rules"][0]["description"] = "Tampered"

        with self.assertRaises(BaselineError):

            self.manager.save_baseline(
                draft, storage
            )

        self.assertEqual(
            list(storage.rglob("*.json")),
            []
        )

    def test_98_reject_corrupted_json(self):

        storage, draft, path = self.make_saved_draft()

        path.write_bytes(b'{"invalid":')

        with self.assertRaises(BaselineError):

            self.manager.load_baseline(
                draft["baseline_id"],
                1,
                storage
            )

    def test_99_reject_duplicate_json_keys(self):

        storage, draft, path = self.make_saved_draft()

        original = path.read_text(
            encoding="utf-8"
        )

        modified = (
            '{"version":1,' +
            original.lstrip()[1:]
        )

        path.write_text(
            modified,
            encoding="utf-8"
        )

        with self.assertRaises(BaselineError):

            self.manager.load_baseline(
                draft["baseline_id"],
                1,
                storage
            )

    def test_100_reject_invalid_utf8(self):

        storage, draft, path = self.make_saved_draft()

        path.write_bytes(b"\xff\xfe\xff")

        with self.assertRaises(BaselineError):

            self.manager.load_baseline(
                draft["baseline_id"],
                1,
                storage
            )

    # ======================================
    # GROUP M: VERSION MANAGEMENT
    # ======================================

    def test_101_empty_version_history(self):

        storage = self.make_storage()
        draft = self.make_draft()

        self.assertEqual(
            self.manager.list_baseline_versions(
                draft["baseline_id"],
                storage
            ),
            []
        )

    def test_102_empty_latest_version(self):

        storage = self.make_storage()
        draft = self.make_draft()

        self.assertIsNone(
            self.manager.get_latest_version(
                draft["baseline_id"],
                storage
            )
        )

    def test_103_initial_version_history(self):

        storage, draft, path = self.make_saved_draft()

        self.assertEqual(
            self.manager.list_baseline_versions(
                draft["baseline_id"],
                storage
            ),
            [1]
        )

    def test_104_create_next_version(self):

        storage, draft, path = self.make_saved_draft()

        v2 = self.make_next_draft(
            draft, storage, 2443
        )

        self.assertEqual(v2["version"], 2)

    def test_105_previous_version_link(self):

        storage, draft, path = self.make_saved_draft()

        v2 = self.make_next_draft(
            draft, storage, 2443
        )

        self.assertEqual(
            v2["previous_version"], 1
        )

    def test_106_baseline_identity_preserved(self):

        storage, draft, path = self.make_saved_draft()

        v2 = self.make_next_draft(
            draft, storage, 2443
        )

        self.assertEqual(
            v2["baseline_id"],
            draft["baseline_id"]
        )

    def test_107_scope_preserved_in_next_version(self):

        storage, draft, path = self.make_saved_draft()

        v2 = self.make_next_draft(
            draft, storage, 2443
        )

        for field in [
            "account_id",
            "region",
            "resource_type",
            "resource_id",
            "vpc_id"
        ]:

            with self.subTest(field=field):

                self.assertEqual(
                    v2[field], draft[field]
                )

    def test_108_new_version_requires_approval(self):

        storage, draft, path = self.make_saved_draft()

        v2 = self.make_next_draft(
            draft, storage, 2443
        )

        self.assertEqual(v2["status"], "DRAFT")
        self.assertIsNone(v2["approved_by"])
        self.assertIsNone(v2["approved_at"])
        self.assertIs(v2["auto_remediation"], False)

    def test_109_save_three_versions(self):

        storage, drafts, paths = self.make_version_chain()

        self.assertTrue(
            all(path.is_file() for path in paths)
        )

        self.assertEqual(
            self.manager.list_baseline_versions(
                drafts[0]["baseline_id"],
                storage
            ),
            [1, 2, 3]
        )

    def test_110_latest_version_is_three(self):

        storage, drafts, paths = self.make_version_chain()

        self.assertEqual(
            self.manager.get_latest_version(
                drafts[0]["baseline_id"],
                storage
            ),
            3
        )

    # ======================================
    # GROUP N: VERSION CHAIN INTEGRITY
    # ======================================

    def test_111_valid_version_chain(self):

        storage, drafts, paths = self.make_version_chain()

        self.assertTrue(
            self.manager.validate_version_chain(
                drafts[0]["baseline_id"],
                storage
            )
        )

    def test_112_all_historical_versions_loadable(self):

        storage, drafts, paths = self.make_version_chain()

        for draft in drafts:

            with self.subTest(version=draft["version"]):

                loaded = self.manager.load_baseline(
                    draft["baseline_id"],
                    draft["version"],
                    storage
                )

                self.assertEqual(loaded, draft)

    def test_113_all_version_hashes_verified(self):

        storage, drafts, paths = self.make_version_chain()

        for draft in drafts:

            with self.subTest(version=draft["version"]):

                loaded = self.manager.load_baseline(
                    draft["baseline_id"],
                    draft["version"],
                    storage
                )

                self.assertTrue(
                    self.manager.verify_content_hash(
                        loaded
                    )
                )

    def test_114_unique_version_hashes(self):

        storage, drafts, paths = self.make_version_chain()

        hashes = {
            draft["content_sha256"]
            for draft in drafts
        }

        self.assertEqual(len(hashes), 3)

    def test_115_historical_file_unchanged(self):

        storage, draft, path = self.make_saved_draft()

        original = path.read_bytes()

        v2 = self.make_next_draft(
            draft, storage, 2443
        )

        self.manager.save_baseline(
            v2, storage
        )

        self.assertEqual(
            path.read_bytes(), original
        )

    def test_116_reject_missing_middle_version(self):

        storage, drafts, paths = self.make_version_chain()

        paths[1].unlink()

        with self.assertRaises(BaselineError):

            self.manager.get_latest_version(
                drafts[0]["baseline_id"],
                storage
            )

    def test_117_reject_tampered_historical_version(self):

        storage, drafts, paths = self.make_version_chain()

        bad = deepcopy(drafts[0])

        bad["rules"][0]["description"] = "Tampered"

        paths[0].write_text(
            json.dumps(bad),
            encoding="utf-8"
        )

        with self.assertRaises(BaselineError):

            self.manager.get_latest_version(
                drafts[0]["baseline_id"],
                storage
            )

    def test_118_reject_wrong_previous_version(self):

        storage, draft, path = self.make_saved_draft()

        v2 = self.make_next_draft(
            draft, storage, 2443
        )

        v2["previous_version"] = None

        with self.assertRaises(BaselineError):

            v2["content_sha256"] = (
                self.manager.calculate_content_hash(v2)
            )

            self.manager.save_baseline(
                v2, storage
            )

    def test_119_restore_historical_rule_configuration(self):

        storage, drafts, paths = self.make_version_chain()

        restored = self.manager.create_next_version(
            drafts[0]["baseline_id"],
            deepcopy(drafts[0]["rules"]),
            "test-admin",
            storage
        )

        self.assertEqual(restored["version"], 4)
        self.assertEqual(restored["previous_version"], 3)

        self.assertEqual(
            restored["rules"],
            drafts[0]["rules"]
        )

        self.assertEqual(
            restored["status"], "DRAFT"
        )

        self.manager.save_baseline(
            restored, storage
        )

        self.assertEqual(
            self.manager.get_latest_version(
                restored["baseline_id"],
                storage
            ),
            4
        )

    def test_120_version_creation_preserves_input(self):

        storage, draft, path = self.make_saved_draft()

        original_draft = deepcopy(draft)
        proposed_rules = deepcopy(draft["rules"])

        for rule in proposed_rules:

            if rule["direction"] == "INBOUND":

                rule["from_port"] = 2443
                rule["to_port"] = 2443

        original_rules = deepcopy(proposed_rules)

        self.manager.create_next_version(
            draft["baseline_id"],
            proposed_rules,
            "test-admin",
            storage
        )

        self.assertEqual(
            draft, original_draft
        )

        self.assertEqual(
            proposed_rules, original_rules
        )



    # ======================================
    # APPROVAL TEST HELPERS
    # ======================================

    def approve_test_draft(
        self, draft, storage, **changes
    ):

        parameters = {
            "baseline_id": draft["baseline_id"],
            "version": draft["version"],
            "approved_by": "test-admin",
            "approver_role": "ADMIN",
            "expected_draft_hash": draft["content_sha256"],
            "storage_dir": storage
        }

        parameters.update(changes)

        return self.manager.approve_baseline(
            **parameters
        )

    def save_test_approval(
        self, draft, storage, **changes
    ):

        parameters = {
            "baseline_id": draft["baseline_id"],
            "version": draft["version"],
            "approved_by": "test-admin",
            "approver_role": "ADMIN",
            "expected_draft_hash": draft["content_sha256"],
            "storage_dir": storage
        }

        parameters.update(changes)

        return self.manager.save_approval(
            **parameters
        )

    def make_approved_draft(self):

        storage, draft, draft_path = (
            self.make_saved_draft()
        )

        approval_path = self.save_test_approval(
            draft, storage
        )

        evidence = self.manager.load_approval(
            draft["baseline_id"],
            draft["version"],
            storage
        )

        return storage, draft, approval_path, evidence

    def make_two_approvals(self):

        storage, v1, path1, evidence1 = (
            self.make_approved_draft()
        )

        v2 = self.make_next_draft(
            v1, storage, 2443
        )

        self.manager.save_baseline(v2, storage)

        path2 = self.save_test_approval(
            v2, storage
        )

        return storage, v1, v2, path1, path2

    def rehash_evidence(self, evidence):

        payload = {
            key: value
            for key, value in evidence.items()
            if key != "evidence_sha256"
        }

        canonical = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False
        ).encode("utf-8")

        evidence["evidence_sha256"] = (
            hashlib.sha256(canonical).hexdigest()
        )

        return evidence

    # ======================================
    # GROUP O: APPROVAL WORKFLOW
    # ======================================

    def test_121_approve_valid_draft(self):

        storage, draft, path = self.make_saved_draft()

        approved = self.approve_test_draft(
            draft, storage
        )

        self.assertEqual(
            approved["status"], "APPROVED"
        )

    def test_122_approved_by_recorded(self):

        storage, draft, path = self.make_saved_draft()

        approved = self.approve_test_draft(
            draft, storage
        )

        self.assertEqual(
            approved["approved_by"], "test-admin"
        )

    def test_123_approval_timestamp_valid(self):

        from datetime import datetime, timezone

        storage, draft, path = self.make_saved_draft()

        approved = self.approve_test_draft(
            draft, storage
        )

        created = datetime.fromisoformat(
            draft["created_at"]
        )

        timestamp = datetime.fromisoformat(
            approved["approved_at"]
        )

        self.assertIsNotNone(timestamp.tzinfo)
        self.assertGreaterEqual(timestamp, created)

        self.assertLessEqual(
            timestamp,
            datetime.now(timezone.utc)
        )

    def test_124_approval_preserves_identity(self):

        storage, draft, path = self.make_saved_draft()

        approved = self.approve_test_draft(
            draft, storage
        )

        for field in [
            "baseline_id",
            "version",
            "account_id",
            "region",
            "resource_id",
            "vpc_id"
        ]:

            with self.subTest(field=field):

                self.assertEqual(
                    approved[field], draft[field]
                )

    def test_125_approval_preserves_rules(self):

        storage, draft, path = self.make_saved_draft()

        approved = self.approve_test_draft(
            draft, storage
        )

        self.assertEqual(
            approved["rules"], draft["rules"]
        )

    def test_126_approved_hash_verified(self):

        storage, draft, path = self.make_saved_draft()

        approved = self.approve_test_draft(
            draft, storage
        )

        self.assertTrue(
            self.manager.verify_content_hash(approved)
        )

    def test_127_approved_hash_differs_from_draft(self):

        storage, draft, path = self.make_saved_draft()

        approved = self.approve_test_draft(
            draft, storage
        )

        self.assertNotEqual(
            approved["content_sha256"],
            draft["content_sha256"]
        )

    def test_128_approval_preserves_original_draft(self):

        storage, draft, path = self.make_saved_draft()

        original = deepcopy(draft)
        original_bytes = path.read_bytes()

        self.approve_test_draft(draft, storage)

        self.assertEqual(draft, original)
        self.assertEqual(
            path.read_bytes(), original_bytes
        )

    def test_129_approval_auto_remediation_disabled(self):

        storage, draft, path = self.make_saved_draft()

        approved = self.approve_test_draft(
            draft, storage
        )

        self.assertIs(
            approved["auto_remediation"], False
        )

    def test_130_approval_preview_not_persisted(self):

        storage, draft, path = self.make_saved_draft()

        self.approve_test_draft(draft, storage)

        approval_path = self.manager.get_approval_path(
            draft["baseline_id"], 1, storage
        )

        self.assertFalse(approval_path.exists())

    # ======================================
    # GROUP P: APPROVAL AUTHORIZATION
    # ======================================

    def test_131_reject_limited_approval(self):

        storage, draft, path = self.make_saved_draft()

        with self.assertRaises(BaselineError):

            self.approve_test_draft(
                draft, storage,
                approver_role="LIMITED"
            )

    def test_132_reject_auditor_approval(self):

        storage, draft, path = self.make_saved_draft()

        with self.assertRaises(BaselineError):

            self.approve_test_draft(
                draft, storage,
                approver_role="AUDITOR"
            )

    def test_133_reject_empty_role(self):

        storage, draft, path = self.make_saved_draft()

        with self.assertRaises(BaselineError):

            self.approve_test_draft(
                draft, storage,
                approver_role=""
            )

    def test_134_reject_empty_approver(self):

        storage, draft, path = self.make_saved_draft()

        with self.assertRaises(BaselineError):

            self.approve_test_draft(
                draft, storage,
                approved_by=""
            )

    def test_135_reject_whitespace_approver(self):

        storage, draft, path = self.make_saved_draft()

        with self.assertRaises(BaselineError):

            self.approve_test_draft(
                draft, storage,
                approved_by="   "
            )

    def test_136_reject_incorrect_reviewed_hash(self):

        storage, draft, path = self.make_saved_draft()

        with self.assertRaises(BaselineError):

            self.approve_test_draft(
                draft, storage,
                expected_draft_hash="f" * 64
            )

    def test_137_reject_missing_approval_version(self):

        storage, draft, path = self.make_saved_draft()

        with self.assertRaises(BaselineError):

            self.approve_test_draft(
                draft, storage, version=99
            )

    def test_138_reject_boolean_approval_version(self):

        storage, draft, path = self.make_saved_draft()

        with self.assertRaises(BaselineError):

            self.approve_test_draft(
                draft, storage, version=True
            )

    def test_139_reject_outdated_version_approval(self):

        storage, draft, path = self.make_saved_draft()

        v2 = self.make_next_draft(
            draft, storage, 2443
        )

        self.manager.save_baseline(v2, storage)

        with self.assertRaises(BaselineError):

            self.approve_test_draft(draft, storage)

    def test_140_rejected_approval_not_saved(self):

        storage, draft, path = self.make_saved_draft()

        with self.assertRaises(BaselineError):

            self.save_test_approval(
                draft, storage,
                approver_role="LIMITED"
            )

        approval_path = self.manager.get_approval_path(
            draft["baseline_id"], 1, storage
        )

        self.assertFalse(approval_path.exists())

    # ======================================
    # GROUP Q: APPROVAL STORAGE
    # ======================================

    def test_141_approval_file_created(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        self.assertTrue(path.is_file())

    def test_142_approval_directory(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        self.assertEqual(
            path.parent.resolve(),
            (storage / "approvals").resolve()
        )

    def test_143_approval_filename(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        expected = (
            draft["baseline_id"] +
            "_v1_approval.json"
        )

        self.assertEqual(path.name, expected)

    def test_144_approval_uuid_valid(self):

        from uuid import UUID

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        self.assertEqual(
            str(UUID(evidence["approval_id"])),
            evidence["approval_id"]
        )

    def test_145_approval_schema_version(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        self.assertEqual(
            evidence["approval_schema_version"],
            "1.0"
        )

    def test_146_approval_draft_hash_linkage(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        self.assertEqual(
            evidence["draft_sha256"],
            draft["content_sha256"]
        )

    def test_147_approval_content_hash_linkage(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        self.assertEqual(
            evidence["approved_sha256"],
            evidence["approved_baseline"]["content_sha256"]
        )

    def test_148_approval_evidence_hash(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        recalculated = self.rehash_evidence(
            deepcopy(evidence)
        )

        self.assertEqual(
            evidence["evidence_sha256"],
            recalculated["evidence_sha256"]
        )

    def test_149_reject_duplicate_approval_save(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        original = path.read_bytes()

        with self.assertRaises(BaselineError):

            self.save_test_approval(draft, storage)

        self.assertEqual(
            path.read_bytes(), original
        )

    def test_150_no_approval_temporary_residue(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        self.assertEqual(
            list(storage.rglob("*.tmp")),
            []
        )

    # ======================================
    # GROUP R: APPROVED BASELINE RETRIEVAL
    # ======================================

    def test_151_no_approved_versions(self):

        storage, draft, path = self.make_saved_draft()

        self.assertEqual(
            self.manager.list_approved_versions(
                draft["baseline_id"], storage
            ),
            []
        )

    def test_152_no_latest_approved_version(self):

        storage, draft, path = self.make_saved_draft()

        self.assertIsNone(
            self.manager.get_latest_approved_version(
                draft["baseline_id"], storage
            )
        )

    def test_153_reject_unapproved_baseline(self):

        storage, draft, path = self.make_saved_draft()

        with self.assertRaises(BaselineError):

            self.manager.get_approved_baseline(
                draft["baseline_id"],
                storage_dir=storage
            )

    def test_154_load_approval_evidence(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        stored = json.loads(
            path.read_text(encoding="utf-8")
        )

        self.assertEqual(evidence, stored)

    def test_155_retrieve_approved_baseline(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        approved = self.manager.get_approved_baseline(
            draft["baseline_id"],
            storage_dir=storage
        )

        self.assertEqual(
            approved,
            evidence["approved_baseline"]
        )

    def test_156_new_draft_not_selected(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        v2 = self.make_next_draft(
            draft, storage, 2443
        )

        self.manager.save_baseline(v2, storage)

        self.assertEqual(
            self.manager.get_latest_version(
                draft["baseline_id"], storage
            ),
            2
        )

        self.assertEqual(
            self.manager.get_latest_approved_version(
                draft["baseline_id"], storage
            ),
            1
        )

    def test_157_approved_version_history(self):

        storage, v1, v2, path1, path2 = (
            self.make_two_approvals()
        )

        self.assertEqual(
            self.manager.list_approved_versions(
                v1["baseline_id"], storage
            ),
            [1, 2]
        )

    def test_158_latest_approved_version_selected(self):

        storage, v1, v2, path1, path2 = (
            self.make_two_approvals()
        )

        approved = self.manager.get_approved_baseline(
            v1["baseline_id"],
            storage_dir=storage
        )

        self.assertEqual(approved["version"], 2)

        inbound = next(
            rule for rule in approved["rules"]
            if rule["direction"] == "INBOUND"
        )

        self.assertEqual(inbound["from_port"], 2443)

    def test_159_historical_approval_retrieval(self):

        storage, v1, v2, path1, path2 = (
            self.make_two_approvals()
        )

        approved = self.manager.get_approved_baseline(
            v1["baseline_id"], 1, storage
        )

        self.assertEqual(approved["version"], 1)

        self.assertEqual(
            approved["rules"], v1["rules"]
        )

    def test_160_independent_manager_retrieval(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        reader = BaselineManager()

        approved = reader.get_approved_baseline(
            draft["baseline_id"],
            storage_dir=storage
        )

        self.assertEqual(
            approved,
            evidence["approved_baseline"]
        )

    # ======================================
    # GROUP S: APPROVAL INTEGRITY
    # ======================================

    def test_161_valid_approval_evidence(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        self.assertTrue(
            self.manager.validate_approval_evidence(
                evidence, storage
            )
        )

    def test_162_reject_tampered_evidence_hash(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        evidence["evidence_sha256"] = "0" * 64

        with self.assertRaises(BaselineError):

            self.manager.validate_approval_evidence(
                evidence, storage
            )

    def test_163_reject_wrong_linked_draft_hash(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        evidence["draft_sha256"] = "f" * 64

        self.rehash_evidence(evidence)

        with self.assertRaises(BaselineError):

            self.manager.validate_approval_evidence(
                evidence, storage
            )

    def test_164_reject_rehashed_rule_modification(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        approved = evidence["approved_baseline"]

        for rule in approved["rules"]:

            if rule["direction"] == "INBOUND":

                rule["from_port"] = 2443
                rule["to_port"] = 2443

        approved["content_sha256"] = (
            self.manager.calculate_content_hash(approved)
        )

        evidence["approved_sha256"] = (
            approved["content_sha256"]
        )

        self.rehash_evidence(evidence)

        with self.assertRaises(BaselineError):

            self.manager.validate_approval_evidence(
                evidence, storage
            )

    def test_165_reject_rehashed_auto_remediation(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        approved = evidence["approved_baseline"]
        approved["auto_remediation"] = True

        with self.assertRaises(BaselineError):

            approved["content_sha256"] = (
                self.manager.calculate_content_hash(approved)
            )

            evidence["approved_sha256"] = (
                approved["content_sha256"]
            )

            self.rehash_evidence(evidence)

            self.manager.validate_approval_evidence(
                evidence, storage
            )

    def test_166_reject_corrupted_approval_json(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        path.write_bytes(b'{"invalid":')

        with self.assertRaises(BaselineError):

            self.manager.load_approval(
                draft["baseline_id"], 1, storage
            )

    def test_167_reject_duplicate_approval_json_keys(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        original = path.read_text(encoding="utf-8")

        modified = (
            '{"version":1,' +
            original.lstrip()[1:]
        )

        path.write_text(
            modified, encoding="utf-8"
        )

        with self.assertRaises(BaselineError):

            self.manager.load_approval(
                draft["baseline_id"], 1, storage
            )

    def test_168_no_fallback_on_corrupted_approval(self):

        storage, v1, v2, path1, path2 = (
            self.make_two_approvals()
        )

        path2.write_bytes(b'{"invalid":')

        with self.assertRaises(BaselineError):

            self.manager.get_approved_baseline(
                v1["baseline_id"],
                storage_dir=storage
            )

    def test_169_reject_approval_of_tampered_draft(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        draft_path = self.manager.get_baseline_path(
            draft["baseline_id"], 1, storage
        )

        draft["rules"][0]["description"] = "Tampered"

        draft_path.write_text(
            json.dumps(draft),
            encoding="utf-8"
        )

        with self.assertRaises(BaselineError):

            self.manager.load_approval(
                draft["baseline_id"], 1, storage
            )

    def test_170_returned_approval_is_independent(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        original_bytes = path.read_bytes()

        approved = self.manager.get_approved_baseline(
            draft["baseline_id"],
            storage_dir=storage
        )

        approved["rules"].clear()

        loaded = self.manager.get_approved_baseline(
            draft["baseline_id"],
            storage_dir=storage
        )

        self.assertEqual(
            loaded, evidence["approved_baseline"]
        )

        self.assertEqual(
            path.read_bytes(), original_bytes
        )



    # ======================================
    # GROUP T: INVALID COLLECTION DATA
    # ======================================

    def test_171_reject_missing_account(self):

        self.collection.pop("account_id")

        with self.assertRaises(BaselineError):
            self.make_draft()

    def test_172_reject_missing_region(self):

        self.collection.pop("region")

        with self.assertRaises(BaselineError):
            self.make_draft()

    def test_173_reject_missing_resource_id(self):

        self.collection.pop("resource_id")

        with self.assertRaises(BaselineError):
            self.make_draft()

    def test_174_reject_missing_raw_rules(self):

        self.collection.pop("raw_rules")

        with self.assertRaises(BaselineError):
            self.make_draft()

    def test_175_reject_incorrect_total_rule_count(self):

        self.collection["total_rules"] = 999

        with self.assertRaises(BaselineError):
            self.make_draft()

    def test_176_reject_incorrect_inbound_count(self):

        self.collection["inbound_count"] = 999

        with self.assertRaises(BaselineError):
            self.make_draft()

    def test_177_reject_incorrect_outbound_count(self):

        self.collection["outbound_count"] = 999

        with self.assertRaises(BaselineError):
            self.make_draft()

    def test_178_reject_invalid_collection_timestamp(self):

        self.collection["collection_started_at"] = (
            "invalid-timestamp"
        )

        with self.assertRaises(BaselineError):
            self.make_draft()

    def test_179_reject_wrong_project_tag(self):

        self.collection["tags"]["Project"] = "OTHER"

        with self.assertRaises(BaselineError):
            self.make_draft()

    def test_180_reject_empty_baseline_name(self):

        with self.assertRaises(BaselineError):

            self.manager.create_draft(
                self.collection,
                "",
                "test-admin"
            )

    # ======================================
    # GROUP U: STORAGE ERROR HANDLING
    # ======================================

    def test_181_reject_oversized_baseline(self):

        storage, draft, path = self.make_saved_draft()

        path.write_bytes(
            b" " * (5 * 1024 * 1024 + 1)
        )

        with self.assertRaises(BaselineError):

            self.manager.load_baseline(
                draft["baseline_id"], 1, storage
            )

    def test_182_reject_invalid_json_constant(self):

        storage, draft, path = self.make_saved_draft()

        original = path.read_text(encoding="utf-8")

        path.write_text(
            '{"invalid":NaN,' + original.lstrip()[1:],
            encoding="utf-8"
        )

        with self.assertRaises(BaselineError):

            self.manager.load_baseline(
                draft["baseline_id"], 1, storage
            )

    def test_183_reject_storage_file_as_directory(self):

        storage = self.make_storage()

        invalid = storage / "not_directory"
        invalid.write_text("test", encoding="utf-8")

        draft = self.make_draft()

        with self.assertRaises(BaselineError):

            self.manager.save_baseline(
                draft, invalid
            )

    def test_184_reject_approved_object_as_draft(self):

        storage, draft, path = self.make_saved_draft()

        approved = self.approve_test_draft(
            draft, storage
        )

        with self.assertRaises(BaselineError):

            self.manager.validate_storage_baseline(
                approved
            )

    def test_185_reject_baseline_filename_identity_mismatch(self):

        storage, draft, path = self.make_saved_draft()

        another = self.make_draft()

        invalid_path = self.manager.get_baseline_path(
            another["baseline_id"], 1, storage
        )

        invalid_path.write_bytes(path.read_bytes())

        with self.assertRaises(BaselineError):

            self.manager.load_baseline(
                another["baseline_id"], 1, storage
            )

    def test_186_reject_baseline_filename_version_mismatch(self):

        storage, draft, path = self.make_saved_draft()

        invalid_path = self.manager.get_baseline_path(
            draft["baseline_id"], 2, storage
        )

        invalid_path.write_bytes(path.read_bytes())

        with self.assertRaises(BaselineError):

            self.manager.load_baseline(
                draft["baseline_id"], 2, storage
            )

    def test_187_reject_missing_initial_version(self):

        storage, drafts, paths = self.make_version_chain()

        paths[0].unlink()

        with self.assertRaises(BaselineError):

            self.manager.get_latest_version(
                drafts[0]["baseline_id"], storage
            )

    def test_188_reject_string_version(self):

        storage = self.make_storage()
        draft = self.make_draft()

        with self.assertRaises(BaselineError):

            self.manager.get_baseline_path(
                draft["baseline_id"], "1", storage
            )

    def test_189_reject_float_version(self):

        storage = self.make_storage()
        draft = self.make_draft()

        with self.assertRaises(BaselineError):

            self.manager.get_baseline_path(
                draft["baseline_id"], 1.0, storage
            )

    def test_190_failed_save_preserves_existing_draft(self):

        storage, draft, path = self.make_saved_draft()

        original = path.read_bytes()

        bad = deepcopy(draft)
        bad["content_sha256"] = "0" * 64

        with self.assertRaises(BaselineError):

            self.manager.save_baseline(
                bad, storage
            )

        self.assertEqual(
            path.read_bytes(), original
        )

        self.assertEqual(
            list(storage.rglob("*.tmp")), []
        )

    # ======================================
    # GROUP V: APPROVAL ERROR HANDLING
    # ======================================

    def test_191_reject_oversized_approval(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        path.write_bytes(
            b" " * (5 * 1024 * 1024 + 1)
        )

        with self.assertRaises(BaselineError):

            self.manager.load_approval(
                draft["baseline_id"], 1, storage
            )

    def test_192_reject_approval_invalid_utf8(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        path.write_bytes(b"\xff\xfe\xff")

        with self.assertRaises(BaselineError):

            self.manager.load_approval(
                draft["baseline_id"], 1, storage
            )

    def test_193_reject_approval_invalid_json_constant(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        original = path.read_text(encoding="utf-8")

        path.write_text(
            '{"invalid":NaN,' + original.lstrip()[1:],
            encoding="utf-8"
        )

        with self.assertRaises(BaselineError):

            self.manager.load_approval(
                draft["baseline_id"], 1, storage
            )

    def test_194_reject_approval_invalid_uuid(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        evidence["approval_id"] = "invalid"

        self.rehash_evidence(evidence)

        with self.assertRaises(BaselineError):

            self.manager.validate_approval_evidence(
                evidence, storage
            )

    def test_195_reject_approval_unknown_schema(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        evidence["approval_schema_version"] = "99.0"

        self.rehash_evidence(evidence)

        with self.assertRaises(BaselineError):

            self.manager.validate_approval_evidence(
                evidence, storage
            )

    def test_196_reject_approval_extra_property(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        evidence["unexpected"] = True

        self.rehash_evidence(evidence)

        with self.assertRaises(BaselineError):

            self.manager.validate_approval_evidence(
                evidence, storage
            )

    def test_197_reject_approval_missing_property(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        evidence.pop("approved_by")

        self.rehash_evidence(evidence)

        with self.assertRaises(BaselineError):

            self.manager.validate_approval_evidence(
                evidence, storage
            )

    def test_198_reject_approval_without_draft(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        draft_path = self.manager.get_baseline_path(
            draft["baseline_id"], 1, storage
        )

        draft_path.unlink()

        with self.assertRaises(BaselineError):

            self.manager.load_approval(
                draft["baseline_id"], 1, storage
            )

    def test_199_reject_corrupted_historical_approval(self):

        storage, v1, v2, path1, path2 = (
            self.make_two_approvals()
        )

        path1.write_bytes(b'{"invalid":')

        with self.assertRaises(BaselineError):

            self.manager.get_approved_baseline(
                v1["baseline_id"],
                storage_dir=storage
            )

    def test_200_reject_approval_path_traversal(self):

        storage = self.make_storage()

        with self.assertRaises(BaselineError):

            self.manager.get_approval_path(
                "../invalid", 1, storage
            )

    # ======================================
    # GROUP W: SAFETY AND ISOLATION
    # ======================================

    def test_201_independent_baseline_histories(self):

        storage = self.make_storage()

        first = self.make_draft()
        second = self.make_draft()

        self.manager.save_baseline(first, storage)
        self.manager.save_baseline(second, storage)

        v2 = self.make_next_draft(
            first, storage, 2443
        )

        self.manager.save_baseline(v2, storage)

        self.assertEqual(
            self.manager.list_baseline_versions(
                first["baseline_id"], storage
            ),
            [1, 2]
        )

        self.assertEqual(
            self.manager.list_baseline_versions(
                second["baseline_id"], storage
            ),
            [1]
        )

    def test_202_independent_approval_histories(self):

        storage = self.make_storage()

        first = self.make_draft()
        second = self.make_draft()

        self.manager.save_baseline(first, storage)
        self.manager.save_baseline(second, storage)

        self.save_test_approval(first, storage)

        self.assertEqual(
            self.manager.list_approved_versions(
                first["baseline_id"], storage
            ),
            [1]
        )

        self.assertEqual(
            self.manager.list_approved_versions(
                second["baseline_id"], storage
            ),
            []
        )

    def test_203_rejected_approval_preserves_history(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        original = path.read_bytes()

        with self.assertRaises(BaselineError):

            self.save_test_approval(
                draft,
                storage,
                approver_role="LIMITED"
            )

        self.assertEqual(
            path.read_bytes(), original
        )

    def test_204_corruption_recovery_requires_valid_evidence(self):

        storage, draft, path, evidence = (
            self.make_approved_draft()
        )

        original = path.read_bytes()

        path.write_bytes(b'{"invalid":')

        with self.assertRaises(BaselineError):

            self.manager.get_approved_baseline(
                draft["baseline_id"],
                storage_dir=storage
            )

        path.write_bytes(original)

        recovered = self.manager.get_approved_baseline(
            draft["baseline_id"],
            storage_dir=storage
        )

        self.assertEqual(
            recovered, evidence["approved_baseline"]
        )

    def test_205_restoration_requires_new_approval(self):

        storage, v1, v2, path1, path2 = (
            self.make_two_approvals()
        )

        restored = self.manager.create_next_version(
            v1["baseline_id"],
            deepcopy(v1["rules"]),
            "test-admin",
            storage
        )

        self.manager.save_baseline(restored, storage)

        self.assertEqual(restored["version"], 3)
        self.assertEqual(restored["status"], "DRAFT")

        self.assertEqual(
            self.manager.get_latest_approved_version(
                v1["baseline_id"], storage
            ),
            2
        )

    def test_206_restored_approval_preserves_history(self):

        storage, v1, v2, path1, path2 = (
            self.make_two_approvals()
        )

        old1 = path1.read_bytes()
        old2 = path2.read_bytes()

        restored = self.manager.create_next_version(
            v1["baseline_id"],
            deepcopy(v1["rules"]),
            "test-admin",
            storage
        )

        self.manager.save_baseline(restored, storage)
        self.save_test_approval(restored, storage)

        self.assertEqual(path1.read_bytes(), old1)
        self.assertEqual(path2.read_bytes(), old2)

        self.assertEqual(
            self.manager.list_approved_versions(
                v1["baseline_id"], storage
            ),
            [1, 2, 3]
        )

    def test_207_retrieval_preserves_all_repository_files(self):

        storage, v1, v2, path1, path2 = (
            self.make_two_approvals()
        )

        before = {
            str(path.relative_to(storage)): path.read_bytes()
            for path in storage.rglob("*")
            if path.is_file()
        }

        self.manager.get_approved_baseline(
            v1["baseline_id"],
            storage_dir=storage
        )

        after = {
            str(path.relative_to(storage)): path.read_bytes()
            for path in storage.rglob("*")
            if path.is_file()
        }

        self.assertEqual(before, after)

    def test_208_offline_workflow_without_aws_session(self):

        from unittest.mock import patch

        with patch(
            "boto3.Session",
            side_effect=AssertionError(
                "Unexpected AWS session"
            )
        ) as aws_session:

            storage, draft, path, evidence = (
                self.make_approved_draft()
            )

            approved = self.manager.get_approved_baseline(
                draft["baseline_id"],
                storage_dir=storage
            )

            self.assertEqual(
                approved["status"], "APPROVED"
            )

            aws_session.assert_not_called()

    def test_209_all_approved_versions_auto_remediation_off(self):

        storage, v1, v2, path1, path2 = (
            self.make_two_approvals()
        )

        for version in [1, 2]:

            with self.subTest(version=version):

                approved = self.manager.get_approved_baseline(
                    v1["baseline_id"], version, storage
                )

                self.assertIs(
                    approved["auto_remediation"], False
                )

    def test_210_complete_offline_safety_workflow(self):

        from unittest.mock import patch

        with patch(
            "boto3.Session",
            side_effect=AssertionError(
                "Unexpected AWS session"
            )
        ) as aws_session:

            storage, v1, v2, path1, path2 = (
                self.make_two_approvals()
            )

            self.assertTrue(
                self.manager.validate_version_chain(
                    v1["baseline_id"], storage
                )
            )

            for version in [1, 2]:

                evidence = self.manager.load_approval(
                    v1["baseline_id"], version, storage
                )

                self.assertTrue(
                    self.manager.validate_approval_evidence(
                        evidence, storage
                    )
                )

                self.assertIs(
                    evidence["approved_baseline"][
                        "auto_remediation"
                    ],
                    False
                )

            self.assertEqual(
                list(storage.rglob("*.tmp")), []
            )

            aws_session.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
