
"""DACN - Drift AI Service V2 with deterministic evidence assembly."""

import hashlib
import time

from copy import deepcopy

import requests

from ai.drift_ai_service import (
    DriftAIService,
    DriftAIServiceError,
    OllamaConnectionError,
    OllamaResponseError,
    validate_ollama_configuration,
    validate_ollama_response,
    read_http_response,
    verify_result_hash,
    MODEL,
    OLLAMA_URL,
    CONNECT_TIMEOUT,
    READ_TIMEOUT,
    MODEL_CONTEXT_WINDOW,
    MAX_OUTPUT_TOKENS
)

from ai.drift_ai_context import (
    build_drift_ai_context,
    verify_context_hash,
    canonical_json
)

from ai.drift_ai_assembly import (
    ASSEMBLY_VERSION,
    build_narrative_prompt,
    assemble_ai_response
)


AI_SERVICE_VERSION = "2.0"

MAX_NARRATIVE_PROMPT_BYTES = 9000


# ==================================================
# NARRATIVE PROMPT INTEGRITY
# ==================================================

def verify_narrative_prompt(package):

    if not isinstance(package, dict):
        return False

    prompt = package.get("prompt")

    if not isinstance(prompt, str):
        return False

    calculated = hashlib.sha256(
        prompt.encode("utf-8")
    ).hexdigest()

    return (
        calculated == package.get("prompt_sha256")
        and package.get("auto_remediation") is False
        and package.get("assembly_version")
        == ASSEMBLY_VERSION
    )


# ==================================================
# STRUCTURED OLLAMA PAYLOAD
# ==================================================

def build_narrative_payload(context, package):

    validate_ollama_configuration()

    if not verify_context_hash(context):

        raise DriftAIServiceError(
            "Context integrity failed"
        )

    if not verify_narrative_prompt(package):

        raise DriftAIServiceError(
            "Narrative prompt integrity failed"
        )

    rebuilt = build_narrative_prompt(context)

    if canonical_json(rebuilt) != canonical_json(package):

        raise DriftAIServiceError(
            "Narrative package reconstruction failed"
        )

    prompt_bytes = len(
        package["prompt"].encode("utf-8")
    )

    if prompt_bytes > MAX_NARRATIVE_PROMPT_BYTES:

        raise DriftAIServiceError(
            "Narrative prompt exceeds size limit"
        )

    estimated_tokens = (
        prompt_bytes + 2
    ) // 3

    if (
        estimated_tokens + MAX_OUTPUT_TOKENS
        > MODEL_CONTEXT_WINDOW
    ):

        raise DriftAIServiceError(
            "Estimated context budget exceeded"
        )

    return {

        "model": MODEL,

        "prompt": package["prompt"],

        "stream": False,

        "format": deepcopy(
            package["json_schema"]
        ),

        "keep_alive": "10m",

        "options": {

            "temperature": 0,

            "num_ctx": MODEL_CONTEXT_WINDOW,

            "num_predict": MAX_OUTPUT_TOKENS
        }
    }


# ==================================================
# REAL LOCAL OLLAMA REQUEST
# ==================================================

def request_narrative(context, package):

    payload = build_narrative_payload(
        context,
        package
    )

    started = time.perf_counter()

    try:

        with requests.Session() as session:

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
                        "Ollama HTTP request failed"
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
            "Local Ollama connection failed"
        ) from exc

    raw_response = validate_ollama_response(
        data
    )

    return {

        "response": raw_response,

        "metadata": {

            "model": MODEL,

            "endpoint": OLLAMA_URL,

            "done": True,

            "done_reason": "stop",

            "structured_output_mode": "JSON_SCHEMA",

            "prompt_eval_count": (
                data["prompt_eval_count"]
            ),

            "eval_count": data["eval_count"],

            "elapsed_seconds": round(
                time.perf_counter() - started,
                6
            ),

            "response_bytes": len(
                raw_response.encode("utf-8")
            )
        }
    }


# ==================================================
# DRIFT AI SERVICE V2
# ==================================================

class DriftAIServiceV2(DriftAIService):

    def initialize_result(self, risk_result):

        result = super().initialize_result(
            risk_result
        )

        result["ai_service_version"] = (
            AI_SERVICE_VERSION
        )

        result["assembly_version"] = (
            ASSEMBLY_VERSION
        )

        result["ai_analysis_mode"] = (
            "DETERMINISTIC_EVIDENCE_ASSEMBLY"
        )

        result["narrative_prompt_sha256"] = None

        result["raw_response_sha256"] = None

        result["assembled_response_sha256"] = None

        result["json_schema_sha256"] = None

        result["approval_reference_reverified"] = False

        result["limitations"].append(
            "Authoritative fields are assembled "
            "from verified Python evidence."
        )

        result["limitations"].append(
            "AI narrative accuracy still requires "
            "human review."
        )

        return result

    # ==============================================
    # ANALYZE VERIFIED RISK RESULT
    # ==============================================

    def _analyze_risk_result(self, risk_result):

        original = deepcopy(risk_result)

        try:

            context = build_drift_ai_context(
                original
            )

        except Exception as exc:

            raise DriftAIServiceError(
                "Invalid drift risk evidence"
            ) from exc

        result = self.initialize_result(
            original
        )

        result["context_sha256"] = (
            context["context_sha256"]
        )

        # ------------------------------------------
        # Build narrative prompt
        # ------------------------------------------

        try:

            package = build_narrative_prompt(
                context
            )

            build_narrative_payload(
                context,
                package
            )

        except Exception:

            return self.fail_analysis(

                result,

                "PROMPT_REJECTED",

                "Narrative prompt validation failed."
            )

        result["narrative_prompt_sha256"] = (
            package["prompt_sha256"]
        )

        result["prompt_sha256"] = (
            package["prompt_sha256"]
        )

        result["json_schema_sha256"] = (
            hashlib.sha256(
                canonical_json(
                    package["json_schema"]
                ).encode("utf-8")
            ).hexdigest()
        )

        # ------------------------------------------
        # Request real narrative
        # ------------------------------------------

        try:

            ollama = request_narrative(
                context,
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

                "Invalid or incomplete Ollama response."
            )

        except Exception:

            return self.fail_analysis(

                result,

                "PROCESSING_ERROR",

                "Narrative request processing failed."
            )

        result["ollama_metadata"] = deepcopy(
            ollama["metadata"]
        )

        raw_response = ollama["response"]

        result["raw_response_sha256"] = (
            hashlib.sha256(
                raw_response.encode("utf-8")
            ).hexdigest()
        )

        # ------------------------------------------
        # Assemble authoritative evidence
        # ------------------------------------------

        try:

            assembly = assemble_ai_response(
                context,
                raw_response
            )

        except Exception:

            result["validation_status"] = "FAIL"

            return self.fail_analysis(

                result,

                "ASSEMBLY_REJECTED",

                "AI narrative did not satisfy "
                "the required structure."
            )

        result["assembled_response_sha256"] = (
            assembly["assembled_response_sha256"]
        )

        result["validation"] = deepcopy(
            assembly["validation"]
        )

        validation = result["validation"]

        result["validation_status"] = (
            validation["status"]
        )

        result["response_sha256"] = (
            validation["response_sha256"]
        )

        # ------------------------------------------
        # Verify assembled result
        # ------------------------------------------

        valid = (

            assembly["context_sha256"]
            == context["context_sha256"]

            and assembly["raw_response_sha256"]
            == result["raw_response_sha256"]

            and assembly["assembled_response_sha256"]
            == validation["response_sha256"]

            and assembly["analysis_accepted"] is True

            and validation["status"]
            in ("PASS", "REVIEW")

            and validation["analysis_accepted"]
            is True

            and validation["source_integrity_verified"]
            is True

            and validation["context_sha256"]
            == context["context_sha256"]

            and validation["prompt_sha256"]
            == package["original_prompt_sha256"]

            and validation["auto_remediation"]
            is False

            and validation["human_review_required"]
            is True

            and isinstance(
                validation["analysis"],
                dict
            )
        )

        if not valid:

            return self.fail_analysis(

                result,

                "VALIDATION_FAILED",

                "Assembled AI analysis failed "
                "evidence validation."
            )

        # ------------------------------------------
        # Reverify approved baseline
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

        result["approval_reference_reverified"] = True

        # ------------------------------------------
        # Final integrity verification
        # ------------------------------------------

        if canonical_json(
            original
        ) != canonical_json(risk_result):

            raise DriftAIServiceError(
                "Original risk evidence changed"
            )

        if canonical_json(
            result["risk_result"]
        ) != canonical_json(original):

            raise DriftAIServiceError(
                "Stored risk evidence changed"
            )

        if not verify_context_hash(context):

            raise DriftAIServiceError(
                "Context integrity changed"
            )

        if canonical_json(
            build_narrative_prompt(context)
        ) != canonical_json(package):

            raise DriftAIServiceError(
                "Narrative package changed"
            )

        # ------------------------------------------
        # Accept advisory analysis
        # ------------------------------------------

        result["analysis"] = deepcopy(
            validation["analysis"]
        )

        result["analysis_accepted"] = True

        result["status"] = "COMPLETED"

        result["ai_status"] = "COMPLETED"

        return self.finalize_result(
            result
        )


# ==================================================
# MODULE INITIALIZATION
# ==================================================

if __name__ == "__main__":

    validate_ollama_configuration()

    print("=" * 65)
    print("DACN DRIFT AI INTEGRATION SERVICE V2")
    print("=" * 65)

    print("SERVICE VERSION:", AI_SERVICE_VERSION)
    print("ASSEMBLY VERSION:", ASSEMBLY_VERSION)
    print("AI MODEL:", MODEL)
    print("OLLAMA URL:", OLLAMA_URL)

    print("STRUCTURED OUTPUT: JSON SCHEMA")
    print("AUTHORITATIVE DATA SOURCE: PYTHON")
    print("AI RESPONSIBILITY: NARRATIVE ONLY")
    print("DETERMINISTIC EVIDENCE ASSEMBLY: ENABLED")
    print("NARRATIVE PROMPT RECONSTRUCTION: ENABLED")
    print("EXISTING VALIDATOR: REUSED")
    print("RAW RESPONSE HASH: SUPPORTED")
    print("ASSEMBLED RESPONSE HASH: SUPPORTED")
    print("APPROVAL REFERENCE RECHECK: SUPPORTED")
    print("RISK-ONLY FALLBACK: SUPPORTED")
    print("SERVICE V1: PRESERVED")
    print("RISK SCORE OVERRIDE: DISABLED")
    print("HUMAN REVIEW: REQUIRED")
    print("AUTO REMEDIATION: OFF")
    print("AWS CONNECTION: NOT PERFORMED")
    print("SQL CONNECTION: NOT PERFORMED")
    print("OLLAMA CONNECTION: NOT PERFORMED")
    print("MODULE INITIALIZATION: PASS")

    print("=" * 65)
