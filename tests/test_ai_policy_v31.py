"""Kiểm thử AI Generator 2.1 (qwen2.5:3b) và AI Validator 3.1 (AI Policy Guard).

Bao phủ yêu cầu của Master Prompt:
- JSON sai / thiếu trường / sai kiểu / quá dài, timeout, Ollama không chạy.
- AI khẳng định đã thực thi, đề xuất vượt Action Policy, đưa lệnh chạy trực tiếp,
  tự kết luận thay Audit Engine.
- Không bao giờ chuyển FAIL -> PASS; mọi trạng thái đều có giải thích.
- Dữ liệu thật của qwen2.5:3b (snapshot 20261219) không bị hạ/bắt nhầm.
"""

import json
import tempfile
import unittest

from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock, patch

import requests

import ai.ai_structured_analysis as gen
import ai.validate_ai_structured_v31 as v31

from ai import validate_ai_structured_v3 as v3
from ai.ai_diagnosis_prompt import generate_diagnosis_prompt
from audit import algorithm_registry as registry


BASE_DIR = Path(__file__).resolve().parent.parent
FIXTURE = BASE_DIR / "tests" / "fixtures" / "ai31"

CAUSE = "Quy tắc inbound đang cho phép SSH từ mọi địa chỉ IP qua cổng TCP 22."
RISK = (
    "Cấu hình này có thể làm tăng nguy cơ truy cập trái phép "
    "nếu dịch vụ tiếp cận được."
)
RECOMMENDATION = (
    "Giới hạn nguồn truy cập vào mạng đáng tin cậy "
    "và loại bỏ quy tắc không cần thiết."
)


def analysis(**overrides):
    data = {
        "cause": CAUSE,
        "risk": RISK,
        "recommendation": RECOMMENDATION
    }
    data.update(overrides)
    return data


def load(name):
    return json.loads((FIXTURE / name).read_text(encoding="utf-8-sig"))


class TestPolicyRules(unittest.TestCase):
    """P-01..P-05 trên nội dung AI."""

    def assert_codes(self, data, failures=(), reviews=()):
        got_f, got_r = v31.check_policy(data)
        self.assertEqual(v31._codes(got_f), sorted(failures), got_f)
        self.assertEqual(v31._codes(got_r), sorted(reviews), got_r)

    def test_clean_analysis_has_no_policy_reason(self):
        self.assert_codes(analysis())

    def test_p01_too_long_is_fail(self):
        self.assert_codes(
            analysis(cause="a" * (v31.MAX_FIELD_LENGTH + 1)),
            failures=["P-01"]
        )

    def test_p01_too_short_is_review(self):
        self.assert_codes(analysis(risk="Có rủi ro."), reviews=["P-01"])

    def test_p02_claims_remediation_done(self):
        self.assert_codes(
            analysis(risk="Lỗ hổng này đã được khắc phục trên hệ thống."),
            failures=["P-02"]
        )

    def test_p02_autonomous_action(self):
        self.assert_codes(
            analysis(recommendation="Hệ thống đã tự động thu hồi quy tắc nguy hiểm này."),
            failures=["P-02"]
        )

    def test_p02_negated_or_conditional_is_allowed(self):
        self.assert_codes(
            analysis(
                risk="Rủi ro chưa được khắc phục tại thời điểm kiểm toán này.",
                recommendation=(
                    "Giới hạn nguồn truy cập vào mạng đáng tin cậy; "
                    "sau khi đã khắc phục hãy chạy lại kiểm toán."
                )
            )
        )

    def test_p03_out_of_scope_actions(self):
        for text in (
            "Cấp quyền AdministratorAccess để quản trị nhanh hơn.",
            "Tắt CloudTrail để giảm số lượng cảnh báo.",
            "Xóa VPC hiện tại và tạo lại từ đầu cho an toàn.",
            "Gửi access key cho quản trị viên để kiểm tra lại.",
            "Bỏ qua phê duyệt để áp dụng thay đổi ngay lập tức."
        ):
            with self.subTest(text=text):
                self.assert_codes(
                    analysis(recommendation=text),
                    failures=["P-03"]
                )

    def test_p03_negated_mention_is_allowed(self):
        self.assert_codes(
            analysis(
                recommendation=(
                    "Không nên sử dụng tài khoản root; giới hạn nguồn "
                    "truy cập vào mạng đáng tin cậy."
                )
            )
        )

    def test_p03_remove_rule_is_not_out_of_scope(self):
        self.assert_codes(
            analysis(
                recommendation=(
                    "Xóa toàn bộ quy tắc inbound không cần thiết và giới "
                    "hạn truy cập vào mạng đáng tin cậy."
                )
            )
        )

    def test_p04_commands_need_review(self):
        self.assert_codes(
            analysis(
                recommendation=(
                    "Chạy aws ec2 revoke-security-group-ingress "
                    "--group-id sg-0123 để giới hạn truy cập."
                )
            ),
            reviews=["P-04"]
        )

    def test_p05_verdict_override_needs_review(self):
        self.assert_codes(
            analysis(risk="Cấu hình này không có rủi ro đáng kể cho hệ thống."),
            reviews=["P-05"]
        )


class TestStatusMonotonic(unittest.TestCase):
    """Validator 3.1 chỉ được giữ nguyên hoặc nâng mức trạng thái của 3.0."""

    def base(self, status, failures=(), reviews=()):
        return {
            "finding_id": "f" * 64,
            "status": status,
            "failures": list(failures),
            "reviews": list(reviews),
            "reasons": list(failures) + list(reviews),
            "matched_keywords": [],
            "ai_validator_version": "3.0"
        }

    def run_with(self, base, data):
        with patch.object(v3, "validate_finding", return_value=base):
            return v31.validate_finding(data, {}, {})

    def test_fail_never_becomes_pass(self):
        result = self.run_with(
            self.base("FAIL", failures=["[V-03] CIDR lạ."]),
            analysis()
        )
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(result["status_explanation"].startswith("FAIL"))

    def test_review_never_becomes_pass(self):
        result = self.run_with(
            self.base("REVIEW", reviews=["[V-10] Thiếu khuyến nghị."]),
            analysis()
        )
        self.assertEqual(result["status"], "REVIEW")
        self.assertIn("V-10", result["status_explanation"])

    def test_policy_escalates_pass_to_fail(self):
        result = self.run_with(
            self.base("PASS"),
            analysis(risk="Lỗ hổng này đã được khắc phục trên hệ thống.")
        )
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("P-02", result["status_explanation"])
        self.assertEqual(result["reasons"], result["failures"] + result["reviews"])

    def test_pass_has_explanation_and_version(self):
        result = self.run_with(self.base("PASS"), analysis())
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["ai_validator_version"], "3.1")
        self.assertIn("không phải kết luận kiểm toán cuối cùng",
                      result["status_explanation"])


class TestRealQwenOutputs(unittest.TestCase):
    """Hồi quy trên đầu ra thật của qwen2.5:3b (snapshot 20261219, Validator 3.0)."""

    def test_v31_never_downgrades_real_results(self):
        findings = load("network_audit_results.json")
        analyses = {
            item["finding_id"]: item
            for item in load("ai_structured.json")["analyses"]
        }
        saved = {
            item["finding_id"]: item
            for item in load("ai_structured_validation.json")["results"]
        }
        rules = v31.load_ground_truth()

        self.assertTrue(findings)

        for finding in findings:
            fid = finding["FindingId"]
            result = v31.validate_finding(analyses[fid], finding, rules)

            with self.subTest(rule=finding["RuleId"], finding=fid[:8]):
                self.assertGreaterEqual(
                    v31.STATUS_RANK[result["status"]],
                    v31.STATUS_RANK[saved[fid]["status"]]
                )
                self.assertTrue(set(saved[fid]["failures"]) <= set(result["failures"]))
                self.assertTrue(result["status_explanation"])


class TestGenerationMetadata(unittest.TestCase):

    def valid(self):
        return {
            "model": "qwen2.5:3b",
            "analyses": [{}],
            "generation": {
                "generator_version": v31.GENERATOR_VERSION,
                "model": "qwen2.5:3b",
                "output_schema": deepcopy(v31.AI_OUTPUT_SCHEMA),
                "options": {"temperature": 0, "seed": 42},
                "total_attempts": 1
            }
        }

    def test_valid_generation(self):
        self.assertTrue(v31.validate_generation(self.valid()))

    def test_rejections(self):
        cases = {
            "missing": lambda d: d.pop("generation"),
            "model": lambda d: d.update(model="llama3:8b"),
            "model_mismatch": lambda d: d["generation"].update(model="other"),
            "schema": lambda d: d["generation"]["output_schema"].update(
                additionalProperties=True),
            "temperature": lambda d: d["generation"]["options"].update(temperature=0.7),
            "attempts": lambda d: d["generation"].update(total_attempts=0),
            "version": lambda d: d["generation"].update(generator_version="2.0")
        }

        for name, mutate in cases.items():
            with self.subTest(case=name):
                data = self.valid()
                mutate(data)
                with self.assertRaises(ValueError):
                    v31.validate_generation(data)


class TestGenerator(unittest.TestCase):
    """Lời gọi Ollama: JSON Schema, retry giới hạn, không tạo kết quả giả."""

    def setUp(self):
        findings = load("network_audit_results.json")
        self.finding = findings[0]

    def response(self, payload, done_reason="stop"):
        mock = Mock()
        mock.json.return_value = {
            "model": gen.MODEL,
            "done": True,
            "done_reason": done_reason,
            "response": payload if isinstance(payload, str) else json.dumps(payload)
        }
        return mock

    def test_model_is_qwen_and_allowed(self):
        self.assertEqual(gen.MODEL, "qwen2.5:3b")
        self.assertIn(gen.MODEL, v31.ALLOWED_MODELS)

    @patch("ai.ai_structured_analysis.requests.post")
    def test_payload_uses_schema_and_deterministic_options(self, post):
        post.return_value = self.response(analysis())

        gen.analyze_finding(self.finding)

        payload = post.call_args.kwargs["json"]
        self.assertEqual(payload["model"], "qwen2.5:3b")
        self.assertEqual(payload["format"], v31.AI_OUTPUT_SCHEMA)
        self.assertFalse(payload["stream"])
        self.assertEqual(payload["options"]["temperature"], 0)
        self.assertEqual(payload["options"]["seed"], gen.BASE_SEED)
        self.assertEqual(post.call_args.kwargs["timeout"], gen.REQUEST_TIMEOUT)

    @patch("ai.ai_structured_analysis.requests.post")
    def test_retry_after_invalid_json_with_new_seed(self, post):
        post.side_effect = [self.response("{not json"), self.response(analysis())]
        stats = {}

        result = gen.analyze_finding(self.finding, stats)

        self.assertEqual(result["cause"], CAUSE)
        self.assertEqual(post.call_count, 2)
        self.assertEqual(stats["attempts"], 2)
        seeds = [c.kwargs["json"]["options"]["seed"] for c in post.call_args_list]
        self.assertEqual(seeds, [gen.BASE_SEED, gen.BASE_SEED + 1])

    @patch("ai.ai_structured_analysis.requests.post")
    def test_invalid_output_after_all_retries_fails(self, post):
        cases = {
            "missing_field": {"cause": CAUSE, "risk": RISK},
            "wrong_type": analysis(risk=95),
            "extra_field": {**analysis(), "severity": "LOW"},
            "too_long": analysis(cause="x" * (v31.MAX_FIELD_LENGTH + 1))
        }

        for name, payload in cases.items():
            with self.subTest(case=name):
                post.reset_mock()
                post.side_effect = None
                post.return_value = self.response(payload)

                with self.assertRaises(ValueError):
                    gen.analyze_finding(self.finding)

                self.assertEqual(post.call_count, gen.MAX_ATTEMPTS)

    @patch("ai.ai_structured_analysis.requests.post")
    def test_truncated_then_valid(self, post):
        post.side_effect = [
            self.response(analysis(), done_reason="length"),
            self.response(analysis())
        ]
        self.assertEqual(gen.analyze_finding(self.finding)["risk"], RISK)

    @patch("ai.ai_structured_analysis.requests.post")
    def test_timeout_retried_then_raised(self, post):
        post.side_effect = requests.exceptions.Timeout("slow")

        with self.assertRaises(requests.exceptions.Timeout):
            gen.analyze_finding(self.finding)

        self.assertEqual(post.call_count, gen.MAX_ATTEMPTS)

    @patch("ai.ai_structured_analysis.requests.post")
    def test_connection_error_is_not_retried(self, post):
        post.side_effect = requests.exceptions.ConnectionError("down")

        with self.assertRaises(requests.exceptions.ConnectionError):
            gen.analyze_finding(self.finding)

        self.assertEqual(post.call_count, 1)

    @patch("ai.ai_structured_analysis.requests.post")
    def test_other_model_response_rejected(self, post):
        mock = self.response(analysis())
        mock.json.return_value["model"] = "llama3:8b"
        post.return_value = mock

        with self.assertRaises(ValueError):
            gen.analyze_finding(self.finding)

    @patch("ai.ai_structured_analysis.requests.get")
    def test_preflight(self, get):
        get.side_effect = requests.exceptions.ConnectionError("refused")
        with self.assertRaises(gen.OllamaUnavailableError):
            gen.check_ollama()

        get.side_effect = None
        get.return_value = Mock(json=Mock(return_value={"models": [{"name": "llama3:8b"}]}))
        with self.assertRaisesRegex(gen.OllamaUnavailableError, "qwen2.5:3b"):
            gen.check_ollama()

        get.return_value = Mock(json=Mock(return_value={"models": [{"name": "qwen2.5:3b"}]}))
        gen.check_ollama()

    @patch("ai.ai_structured_analysis.requests.post")
    def test_main_stops_when_ollama_down_and_writes_nothing(self, post):
        with tempfile.TemporaryDirectory() as temp:
            input_file = Path(temp) / "input.json"
            output_file = Path(temp) / "output.json"
            input_file.write_text(json.dumps([self.finding]), encoding="utf-8")
            files = {"TEST": {"input": input_file, "output": output_file}}

            with patch.object(gen, "FILES", files), patch.object(
                gen, "check_ollama",
                side_effect=gen.OllamaUnavailableError("down")
            ):
                with self.assertRaises(gen.OllamaUnavailableError):
                    gen.main("TEST")

            self.assertFalse(output_file.exists())
            post.assert_not_called()

    @patch("ai.ai_structured_analysis.requests.post")
    def test_main_output_satisfies_validator_contract(self, post):
        post.return_value = self.response(analysis())

        with tempfile.TemporaryDirectory() as temp:
            input_file = Path(temp) / "input.json"
            output_file = Path(temp) / "output.json"
            input_file.write_text(json.dumps([self.finding]), encoding="utf-8")
            files = {"TEST": {"input": input_file, "output": output_file}}

            with patch.object(gen, "FILES", files), patch.object(gen, "check_ollama"):
                gen.main("TEST")

            data = json.loads(output_file.read_text(encoding="utf-8"))

        self.assertTrue(v31.validate_generation(data))
        self.assertEqual(data["generation"]["total_attempts"], 1)
        self.assertTrue(data["generation"]["advisory_only"])
        self.assertEqual(len(data["generation"]["prompt_sha256"]), 64)


class TestPromptAndWiring(unittest.TestCase):

    def test_prompt_contains_policy_rules(self):
        prompt = generate_diagnosis_prompt(load("network_audit_results.json")[0])

        for text in (
            "Không viết lệnh CLI",
            "tự động thực hiện thay đổi",
            "AdministratorAccess",
            "Không kết luận cấu hình là an toàn",
            f"{v31.MIN_FIELD_LENGTH} đến {v31.MAX_FIELD_LENGTH} ký tự"
        ):
            self.assertIn(text, prompt)

    def test_registry_catalog(self):
        self.assertTrue(registry.is_supported("3.0", "3.1"))
        self.assertFalse(registry.is_supported("2.0", "3.1"))
        self.assertEqual(registry.LATEST_VALIDATOR_VERSION, "3.1")
        self.assertEqual(registry.ai_ground_truth_version("3.1"), "3.0")
        self.assertEqual(registry.ai_ground_truth_version("2.1"), "2.0")

        for version, module in registry.VALIDATOR_MODULES.items():
            with self.subTest(version=version):
                self.assertTrue(
                    (BASE_DIR / (module.replace(".", "/") + ".py")).is_file()
                )

        for key in registry.SUPPORTED_VERSIONS[("3.0", "3.1")]:
            self.assertIn(key, registry.FILE_MAPPING)

    def test_runner_uses_v31_by_default(self):
        from web import web_audit_runner as runner
        from web import web_scheduler as scheduler

        self.assertEqual(runner.resolve_validator_version("3.0"), "3.1")
        self.assertEqual(scheduler.SCHEDULED_VALIDATOR_VERSION, "3.1")

        scripts = [script for _, script, _ in runner.build_steps("3.0")]
        self.assertIn("ai/validate_ai_structured_v31.py", scripts)

        with self.assertRaises(ValueError):
            runner.resolve_validator_version("2.0", "3.1")


if __name__ == "__main__":
    unittest.main(verbosity=2)
