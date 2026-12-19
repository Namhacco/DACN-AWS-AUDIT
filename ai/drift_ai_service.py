
"""Integrate verified drift risk evidence with local Ollama AI."""

import hashlib
import json
import time

from copy import deepcopy
from datetime import datetime, timezone
from uuid import uuid4

import requests

from audit.drift_risk_service import (
    DriftRiskService
)

from ai.ai_structured_analysis import (
    MODEL,
    OLLAMA_URL
)

from ai.drift_ai_context import (
    DriftAIContextError,
    build_drift_ai_context,
    verify_context_hash,
    canonical_json
)

from ai.drift_ai_prompt import (
    DriftAIPromptError,
    build_drift_ai_prompt,
    verify_prompt_hash,
    MODEL_CONTEXT_WINDOW,
    MAX_OUTPUT_TOKENS
)

from ai.drift_ai_validator import (
    validate_drift_ai_response,
    reject_duplicate_keys,
    reject_invalid_constant
)


AI_SERVICE_VERSION = "1.0"

EXPECTED_MODEL = "qwen2.5:3b"

EXPECTED_OLLAMA_URL = (
    "http://127.0.0.1:11434/api/generate"
)

CONNECT_TIMEOUT = 5

READ_TIMEOUT = 180

MAX_HTTP_RESPONSE_BYTES = 512 * 1024

MAX_AI_RESPONSE_BYTES = 64 * 1024


class DriftAIServiceError(Exception):
    """Drift AI integration failure."""


class OllamaConnectionError(DriftAIServiceError):
    """Local Ollama connection failure."""


class OllamaResponseError(DriftAIServiceError):
    """Invalid or incomplete Ollama response."""


# ==================================================
# COMMON HELPERS
# ==================================================

def utc_now():

    return datetime.now(
        timezone.utc
    ).isoformat()


def calculate_result_hash(result):

    payload = deepcopy(result)

    payload.pop("result_sha256", None)

    return hashlib.sha256(
        canonical_json(payload).encode("utf-8")
    ).hexdigest()


def verify_result_hash(result):

    if not isinstance(result, dict):
        return False

    try:

        return (
            result.get("result_sha256")
            == calculate_result_hash(result)
        )

    except (
        ValueError,
        TypeError,
        RecursionError
    ):

        return False


# ==================================================
# LOCAL OLLAMA CONFIGURATION
# ==================================================

def validate_ollama_configuration():

    if MODEL != EXPECTED_MODEL:

        raise DriftAIServiceError(
            "Unexpected Ollama model"
        )

    if OLLAMA_URL != EXPECTED_OLLAMA_URL:

        raise DriftAIServiceError(
            "Only the configured local Ollama "
            "endpoint is permitted"
        )

    return True


# ==================================================
# OLLAMA REQUEST PAYLOAD
# ==================================================

def build_ollama_payload(prompt_package):

    validate_ollama_configuration()

    if not verify_prompt_hash(prompt_package):

        raise DriftAIServiceError(
            "Prompt integrity verification failed"
        )

    if prompt_package.get(
        "auto_remediation"
    ) is not False:

        raise DriftAIServiceError(
            "Unsafe prompt remediation state"
        )

    if prompt_package.get(
        "model_context_window"
    ) != MODEL_CONTEXT_WINDOW:

        raise DriftAIServiceError(
            "Unexpected context window"
        )

    if prompt_package.get(
        "max_output_tokens"
    ) != MAX_OUTPUT_TOKENS:

        raise DriftAIServiceError(
            "Unexpected output token limit"
        )

    return {

        "model": MODEL,

        "prompt": prompt_package["prompt"],

        "stream": False,

        "format": "json",

        "options": {

            "temperature": 0,

            "num_ctx": MODEL_CONTEXT_WINDOW,

            "num_predict": MAX_OUTPUT_TOKENS
        }
    }


# ==================================================
# BOUNDED HTTP RESPONSE
# ==================================================

def read_http_response(response):

    content = bytearray()

    for chunk in response.iter_content(
        chunk_size=8192
    ):

        if not chunk:
            continue

        if (
            len(content) + len(chunk)
            > MAX_HTTP_RESPONSE_BYTES
        ):

            raise OllamaResponseError(
                "Ollama HTTP response exceeds size limit"
            )

        content.extend(chunk)

    try:

        data = json.loads(
            content.decode("utf-8"),
            object_pairs_hook=reject_duplicate_keys,
            parse_constant=reject_invalid_constant
        )

    except (
        ValueError,
        UnicodeError,
        TypeError,
        RecursionError
    ) as exc:

        raise OllamaResponseError(
            "Invalid Ollama HTTP JSON response"
        ) from exc

    except Exception as exc:

        raise OllamaResponseError(
            "Ollama response parsing failed"
        ) from exc

    if not isinstance(data, dict):

        raise OllamaResponseError(
            "Invalid Ollama response object"
        )

    return data


# ==================================================
# OLLAMA RESPONSE VALIDATION
# ==================================================

def validate_ollama_response(data):

    if data.get("error"):

        raise OllamaResponseError(
            "Ollama reported a generation error"
        )

    if data.get("model") != MODEL:

        raise OllamaResponseError(
            "Unexpected response model"
        )

    if data.get("done") is not True:

        raise OllamaResponseError(
            "Incomplete AI generation"
        )

    if data.get("done_reason") != "stop":

        raise OllamaResponseError(
            "AI generation did not finish normally"
        )

    response_text = data.get("response")

    if (
        not isinstance(response_text, str)
        or not response_text.strip()
    ):

        raise OllamaResponseError(
            "Empty or invalid AI response"
        )

    if len(
        response_text.encode("utf-8")
    ) > MAX_AI_RESPONSE_BYTES:

        raise OllamaResponseError(
            "AI response exceeds size limit"
        )

    for field in (
        "prompt_eval_count",
        "eval_count"
    ):

        value = data.get(field)

        if (
            type(value) is not int
            or value < 1
        ):

            raise OllamaResponseError(
                f"Invalid token metadata: {field}"
            )

    if data["eval_count"] > MAX_OUTPUT_TOKENS:

        raise OllamaResponseError(
            "AI output token limit exceeded"
        )

    if (
        data["prompt_eval_count"]
        + data["eval_count"]
        > MODEL_CONTEXT_WINDOW
    ):

        raise OllamaResponseError(
            "Reported context window exceeded"
        )

    return response_text


# ==================================================
# LOCAL OLLAMA CLIENT
# ==================================================

def request_ollama(prompt_package):

    payload = build_ollama_payload(
        prompt_package
    )

    started = time.perf_counter()

    try:

        with requests.Session() as session:

            # Do not inherit external proxy settings.
            session.trust_env = False

            with session.post(

                OLLAMA_URL,

                json=payload,

                timeout=(
                    CONNECT_TIMEOUT,
                    READ_TIMEOUT
                ),

                allow_redirects=False,

                stream=True

            ) as response:

                if response.status_code != 200:

                    raise OllamaConnectionError(
                        "Ollama returned an HTTP error"
                    )

                data = read_http_response(
                    response
                )

    except requests.exceptions.Timeout as exc:

        raise OllamaConnectionError(
            "Ollama request timed out"
        ) from exc

    except requests.exceptions.RequestException as exc:

        raise OllamaConnectionError(
            "Unable to communicate with local Ollama"
        ) from exc

    response_text = validate_ollama_response(
        data
    )

    elapsed = round(
        time.perf_counter() - started,
        6
    )

    return {

        "response": response_text,

        "metadata": {

            "model": MODEL,

            "endpoint": OLLAMA_URL,

            "done": True,

            "done_reason": "stop",

            "prompt_eval_count": (
                data["prompt_eval_count"]
            ),

            "eval_count": data["eval_count"],

            "elapsed_seconds": elapsed,

            "response_bytes": len(
                response_text.encode("utf-8")
            )
        }
    }


# ==================================================
# DRIFT AI INTEGRATION SERVICE
# ==================================================

class DriftAIService:

    def __init__(self, storage_dir=None):

        validate_ollama_configuration()

        self.risk_service = DriftRiskService(
            storage_dir=storage_dir
        )

    # ==============================================
    # RESULT INITIALIZATION
    # ==============================================

    def initialize_result(self, risk_result):

        return {

            "ai_service_version": (
                AI_SERVICE_VERSION
            ),

            "analysis_id": str(uuid4()),

            "started_at": utc_now(),

            "completed_at": None,

            "status": "PENDING",

            "ai_status": "NOT_STARTED",

            "validation_status": "NOT_PERFORMED",

            "model": MODEL,

            "assessment_id": risk_result[
                "assessment_id"
            ],

            "detection_id": risk_result[
                "detection_id"
            ],

            "detection_mode": risk_result[
                "detection_mode"
            ],

            "baseline_id": risk_result[
                "baseline_id"
            ],

            "baseline_version": risk_result[
                "baseline_version"
            ],

            "approval_id": risk_result[
                "approval_id"
            ],

            "approved_sha256": risk_result[
                "approved_sha256"
            ],

            "evidence_sha256": risk_result[
                "evidence_sha256"
            ],

            "snapshot_sha256": risk_result.get(
                "snapshot_sha256"
            ),

            "resource": deepcopy(
                risk_result["resource"]
            ),

            "assessment_status": (
                risk_result["assessment_status"]
            ),

            "drift_status": (
                risk_result["drift_status"]
            ),

            "risk_trend": (
                risk_result["risk_trend"]
            ),

            "summary": deepcopy(
                risk_result["summary"]
            ),

            "risk_result": deepcopy(
                risk_result
            ),

            "risk_result_preserved": True,

            "context_sha256": None,

            "prompt_sha256": None,

            "response_sha256": None,

            "ollama_metadata": None,

            "validation": None,

            "analysis": None,

            "analysis_accepted": False,

            "errors": [],

            "human_review_required": True,

            "auto_remediation": False,

            "limitations": [

                "AI analysis is advisory only.",

                "Risk scoring remains provisional.",

                "AI cannot override audit evidence.",

                "Natural language validation "
                "is heuristic.",

                "Reported token counts do not "
                "prove that input was not truncated.",

                "Human review is required.",

                "No automatic remediation."
            ]
        }

    # ==============================================
    # RESULT FINALIZATION
    # ==============================================

    def finalize_result(self, result):

        result["completed_at"] = utc_now()

        result["auto_remediation"] = False

        result["human_review_required"] = True

        result["result_sha256"] = (
            calculate_result_hash(result)
        )

        if not verify_result_hash(result):

            raise DriftAIServiceError(
                "Final result integrity check failed"
            )

        return result

    # ==============================================
    # SAFE FAILURE HANDLING
    # ==============================================

    
    def fail_analysis(
        self,
        result,
        ai_status,
        message
    ):

        result["status"] = "RISK_ONLY"

        result["ai_status"] = ai_status

        result["analysis"] = None

        result["analysis_accepted"] = False

        validation = result.get("validation")

        if isinstance(validation, dict):

            validation["analysis"] = None

            validation["analysis_accepted"] = False

        result["errors"].append(message)

        return self.finalize_result(
            result
        )


    # ==============================================
    # VERIFIED RISK ANALYSIS
    # ==============================================

    def _analyze_risk_result(self, risk_result):

        original = deepcopy(risk_result)

        try:

            context = build_drift_ai_context(
                original
            )

        except DriftAIContextError as exc:

            raise DriftAIServiceError(
                "Invalid drift risk evidence"
            ) from exc

        result = self.initialize_result(
            original
        )

        result["context_sha256"] = (
            context["context_sha256"]
        )

        if not verify_context_hash(context):

            raise DriftAIServiceError(
                "Context integrity check failed"
            )

        # ------------------------------------------
        # Build prompt
        # ------------------------------------------

        try:

            package = build_drift_ai_prompt(
                context
            )

        except DriftAIPromptError:

            return self.fail_analysis(

                result,

                "PROMPT_REJECTED",

                "AI prompt could not be built "
                "within configured limits."
            )

        result["prompt_sha256"] = (
            package["prompt_sha256"]
        )

        # ------------------------------------------
        # Request local Ollama
        # ------------------------------------------

        try:

            ollama = request_ollama(
                package
            )

        except OllamaConnectionError:

            return self.fail_analysis(

                result,

                "UNAVAILABLE",

                "Local Ollama connection failed."
            )

        except OllamaResponseError:

            return self.fail_analysis(

                result,

                "INVALID_RESPONSE",

                "Ollama returned an invalid "
                "or incomplete response."
            )

        except Exception:

            return self.fail_analysis(

                result,

                "PROCESSING_ERROR",

                "AI request processing failed."
            )

        result["ollama_metadata"] = deepcopy(
            ollama["metadata"]
        )

        # ------------------------------------------
        # Validate AI analysis
        # ------------------------------------------

        validation = validate_drift_ai_response(

            context,

            package,

            ollama["response"]
        )

        result["validation"] = deepcopy(
            validation
        )

        result["validation_status"] = (
            validation["status"]
        )

        result["response_sha256"] = (
            validation["response_sha256"]
        )

        if (
            validation["status"] not in (
                "PASS",
                "REVIEW"
            )
            or validation["analysis_accepted"]
            is not True
            or validation["source_integrity_verified"]
            is not True
            or validation["auto_remediation"]
            is not False
            or validation["human_review_required"]
            is not True
        ):

            return self.fail_analysis(

                result,

                "VALIDATION_FAILED",

                "AI analysis did not pass "
                "evidence validation."
            )

        # ------------------------------------------
        # Recheck approved reference after AI
        # ------------------------------------------

        try:

            self.risk_service.verify_reference(
                original["drift_result"]
            )

        except Exception:

            return self.fail_analysis(

                result,

                "REFERENCE_CHANGED",

                "Approved baseline reference "
                "could not be reverified."
            )

        # ------------------------------------------
        # Final integrity checks
        # ------------------------------------------

        if canonical_json(
            result["risk_result"]
        ) != canonical_json(original):

            raise DriftAIServiceError(
                "Original risk evidence changed"
            )

        if canonical_json(
            risk_result
        ) != canonical_json(original):

            raise DriftAIServiceError(
                "Input risk evidence changed"
            )

        if not verify_context_hash(context):

            raise DriftAIServiceError(
                "Context integrity changed"
            )

        if not verify_prompt_hash(package):

            raise DriftAIServiceError(
                "Prompt integrity changed"
            )

        # ------------------------------------------
        # Accept advisory AI analysis
        # ------------------------------------------

        result["status"] = "COMPLETED"

        result["ai_status"] = "COMPLETED"

        result["analysis"] = deepcopy(
            validation["analysis"]
        )

        result["analysis_accepted"] = True

        return self.finalize_result(
            result
        )

    # ==============================================
    # SNAPSHOT ANALYSIS
    # ==============================================

    def analyze_from_snapshot(
        self,
        baseline_id,
        current_snapshot
    ):

        try:

            risk_result = (
                self.risk_service.assess_from_snapshot(

                    baseline_id,

                    current_snapshot
                )
            )

        except Exception as exc:

            raise DriftAIServiceError(
                "Snapshot risk assessment failed"
            ) from exc

        return self._analyze_risk_result(
            risk_result
        )

    # ==============================================
    # LIVE AWS ANALYSIS
    # ==============================================

    def analyze_live(self, baseline_id):

        try:

            risk_result = (
                self.risk_service.assess_live(
                    baseline_id
                )
            )

        except Exception as exc:

            raise DriftAIServiceError(
                "Live AWS risk assessment failed"
            ) from exc

        return self._analyze_risk_result(
            risk_result
        )


# ==================================================
# MODULE INITIALIZATION
# ==================================================

if __name__ == "__main__":

    validate_ollama_configuration()

    print("=" * 65)
    print("DACN DRIFT AI INTEGRATION SERVICE")
    print("=" * 65)

    print("SERVICE VERSION:", AI_SERVICE_VERSION)

    print("AI MODEL:", MODEL)

    print("OLLAMA URL:", OLLAMA_URL)

    print("LOCAL ENDPOINT RESTRICTION: ENABLED")
    print("EXTERNAL PROXY INHERITANCE: DISABLED")
    print("HTTP REDIRECTS: DISABLED")
    print("STRUCTURED JSON RESPONSE: ENABLED")
    print("SNAPSHOT ANALYSIS: SUPPORTED")
    print("LIVE AWS ANALYSIS: SUPPORTED")
    print("RISK EVIDENCE PRESERVATION: SUPPORTED")
    print("AI RESPONSE VALIDATION: SUPPORTED")
    print("APPROVAL REFERENCE RECHECK: SUPPORTED")
    print("RISK-ONLY FALLBACK: SUPPORTED")
    print("RESULT SHA-256: SUPPORTED")

    print("CONNECT TIMEOUT:", CONNECT_TIMEOUT)

    print("READ TIMEOUT:", READ_TIMEOUT)

    print("MODEL CONTEXT WINDOW:", MODEL_CONTEXT_WINDOW)

    print("MAX OUTPUT TOKENS:", MAX_OUTPUT_TOKENS)

    print("RISK SCORE OVERRIDE: DISABLED")
    print("HUMAN REVIEW: REQUIRED")
    print("AUTO REMEDIATION: OFF")
    print("AWS CONNECTION: NOT PERFORMED")
    print("SQL CONNECTION: NOT PERFORMED")
    print("OLLAMA CONNECTION: NOT PERFORMED")
    print("MODULE INITIALIZATION: PASS")

    print("=" * 65)
