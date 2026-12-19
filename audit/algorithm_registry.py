# Quan ly kho luu tru phien ban thuat toan theo SHA-256

import hashlib
import json
import re

from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent

REGISTRY_DIR = BASE_DIR / "algorithm_registry"

REGISTRY_FILE = REGISTRY_DIR / "registry.json"

OBJECTS_DIR = REGISTRY_DIR / "objects"

SCHEMA_VERSION = "1.0"


# Danh sach file thuat toan duoc phep
FILE_MAPPING = {
    "audit_engine":
        "audit/security_audit_engine.py",

    "ground_truth":
        "ground_truth/security_ground_truth_v2.json",

    "ai_validator":
        "validate_ai_structured.py",

    "ai_content_validator":
        "ai/ai_content_validator.py",

    "diagnosis_context":
        "ai/ai_diagnosis_context.py",

    "audit_engine_v3":
        "audit/security_audit_engine_v3.py",

    "ground_truth_v3":
        "ground_truth/security_ground_truth_v3.json",

    "risk_scoring":
        "audit/risk_scoring.py",

    "risk_classification":
        "audit/risk_classification.py",

    "ai_validator_v3":
        "ai/validate_ai_structured_v3.py",

    "ai_validator_v31":
        "ai/validate_ai_structured_v31.py"
}


BASE_KEYS = {
    "audit_engine",
    "ground_truth",
    "ai_validator",
    "ai_content_validator",
    "diagnosis_context"
}

V3_KEYS = BASE_KEYS | {
    "audit_engine_v3",
    "ground_truth_v3",
    "risk_scoring",
    "risk_classification"
}

# Nguon duy nhat cho cac cap (Audit Engine, AI Validator) hop le.
# Cac module khac phai import tu day thay vi tu khai bao lai.
SUPPORTED_VERSIONS = {
    ("2.0", "2.1"): BASE_KEYS,
    ("3.0", "2.1"): V3_KEYS,
    ("3.0", "3.0"): V3_KEYS | {"ai_validator_v3"},
    # 3.1 ke thua toan bo kiem chung 3.0 va bo sung AI Policy Guard.
    ("3.0", "3.1"): V3_KEYS | {"ai_validator_v3", "ai_validator_v31"}
}

SUPPORTED_COMBINATIONS = frozenset(SUPPORTED_VERSIONS)

ENGINE_VERSIONS = frozenset(
    engine for engine, _ in SUPPORTED_VERSIONS
)

VALIDATOR_VERSIONS = frozenset(
    validator for _, validator in SUPPORTED_VERSIONS
)

# Cac Validator dung Ground Truth 3.0 (Risk Model 1.1).
V3_VALIDATOR_VERSIONS = frozenset({"3.0", "3.1"})

# Phien ban dung cho moi lan kiem toan moi.
LATEST_ENGINE_VERSION = "3.0"
LATEST_VALIDATOR_VERSION = "3.1"

# Module thuc thi tung phien ban Validator (chay bang python -m).
VALIDATOR_MODULES = {
    "2.1": "validate_ai_structured",
    "3.0": "ai.validate_ai_structured_v3",
    "3.1": "ai.validate_ai_structured_v31"
}


def is_supported(engine_version, validator_version):
    """Tra ve True neu cap phien ban nam trong danh muc da kiem dinh."""
    return (engine_version, validator_version) in SUPPORTED_COMBINATIONS


def require_supported(engine_version, validator_version):
    """Raise ValueError neu cap phien ban khong duoc ho tro."""
    if not is_supported(engine_version, validator_version):
        raise ValueError(
            "Unsupported engine and validator combination"
        )


def ai_ground_truth_version(validator_version):
    """Phien ban Ground Truth ma Validator su dung."""
    return (
        "3.0"
        if validator_version in V3_VALIDATOR_VERSIONS
        else "2.0"
    )


# Kiem tra dinh dang SHA-256
def validate_hash(value):

    if not isinstance(value, str):
        raise ValueError("Invalid SHA-256 type")

    if not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError("Invalid SHA-256 format")

    return value


# Tinh SHA-256 cua file
def sha256_file(path):

    digest = hashlib.sha256()

    with Path(path).open("rb") as file:

        for block in iter(
            lambda: file.read(65536), b""
        ):
            digest.update(block)

    return digest.hexdigest()


# Kiem tra bo fingerprint theo phien ban
def validate_fingerprints(
    engine_version,
    validator_version,
    fingerprints
):

    versions = (
        engine_version,
        validator_version
    )

    if versions not in SUPPORTED_VERSIONS:
        raise ValueError("Unsupported algorithm versions")

    if not isinstance(fingerprints, dict):
        raise ValueError("Invalid fingerprints")

    expected = SUPPORTED_VERSIONS[versions]

    if set(fingerprints) != expected:
        raise ValueError("Unexpected fingerprint keys")

    for value in fingerprints.values():
        validate_hash(value)

    return True


# Tao dinh danh duy nhat cho bo thuat toan
def get_group_id(
    engine_version,
    validator_version,
    fingerprints
):

    validate_fingerprints(
        engine_version,
        validator_version,
        fingerprints
    )

    identity = {
        "engine_version": engine_version,
        "validator_version": validator_version,
        "fingerprints": fingerprints
    }

    canonical = json.dumps(
        identity,
        sort_keys=True,
        separators=(",", ":")
    )

    return hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()


# Doc va kiem tra cau truc Registry
def load_registry():

    if not REGISTRY_FILE.is_file():
        raise FileNotFoundError(REGISTRY_FILE)

    data = json.loads(
        REGISTRY_FILE.read_text(encoding="utf-8")
    )

    if not isinstance(data, dict):
        raise ValueError("Invalid registry structure")

    if data.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("Unsupported registry schema")

    if data.get("file_mapping") != FILE_MAPPING:
        raise ValueError("Invalid registry file mapping")

    for key in (
        "objects",
        "historical_groups",
        "current_fingerprints"
    ):

        if not isinstance(data.get(key), dict):
            raise ValueError(
                f"Invalid registry field: {key}"
            )

    current = data["current_fingerprints"]

    if set(current) != set(FILE_MAPPING):
        raise ValueError("Invalid archived current fingerprints")

    for value in current.values():
        validate_hash(value)

    return data


# Kiem tra object bang SHA-256 thuc te
def verify_object(digest, registry=None):

    validate_hash(digest)

    if registry is None:
        registry = load_registry()

    item = registry["objects"].get(digest)

    if item is None:
        raise FileNotFoundError(
            f"Object not registered: {digest}"
        )

    expected_path = f"objects/{digest}/source"

    if item.get("object_path") != expected_path:
        raise ValueError("Invalid object path")

    if item.get("sha256") != digest:
        raise ValueError("Invalid object metadata")

    path = OBJECTS_DIR / digest / "source"

    # Ngan duong dan thoat kho luu tru
    if not path.resolve().is_relative_to(
        OBJECTS_DIR.resolve()
    ):
        raise ValueError("Unsafe object path")

    if not path.is_file():
        raise FileNotFoundError(path)

    if path.stat().st_size != item.get("size"):
        raise ValueError("Object size mismatch")

    if sha256_file(path) != digest:
        raise ValueError("Object SHA-256 mismatch")

    return path


# Tinh fingerprint tu ma nguon dang su dung
def get_current_fingerprints(
    engine_version,
    validator_version
):

    versions = (
        engine_version,
        validator_version
    )

    if versions not in SUPPORTED_VERSIONS:
        raise ValueError("Unsupported algorithm versions")

    return {
        key: sha256_file(
            BASE_DIR / FILE_MAPPING[key]
        )
        for key in sorted(
            SUPPORTED_VERSIONS[versions]
        )
    }


# Tra cuu thuat toan, khong thuc thi ma luu tru
def resolve_algorithm(
    engine_version,
    validator_version,
    fingerprints
):

    group_id = get_group_id(
        engine_version,
        validator_version,
        fingerprints
    )

    registry = load_registry()

    current = get_current_fingerprints(
        engine_version,
        validator_version
    )

    archived = {}
    missing = []
    invalid = {}

    for key, digest in fingerprints.items():

        try:

            path = verify_object(
                digest, registry
            )

            archived[key] = str(path)

        except FileNotFoundError:

            missing.append(key)

        except (ValueError, OSError) as exc:

            invalid[key] = str(exc)

    if current == fingerprints:
        status = "CURRENT"

    elif invalid:
        status = "ARCHIVE_INVALID"

    elif missing:
        status = "UNAVAILABLE"

    else:
        status = "ARCHIVED"

    return {
        "group_id": group_id,
        "engine_version": engine_version,
        "validator_version": validator_version,
        "status": status,
        "current_match": current == fingerprints,
        "archived_files": archived,
        "missing_files": sorted(missing),
        "invalid_files": invalid,
        "runtime_verified": False
    }


# Kiem tra toan bo object va nhom thuat toan
def verify_registry():

    registry = load_registry()

    verified = []
    invalid = {}

    for digest in registry["objects"]:

        try:

            verify_object(
                digest, registry
            )

            verified.append(digest)

        except Exception as exc:

            invalid[digest] = str(exc)

    groups = {}

    for group_id, group in (
        registry["historical_groups"].items()
    ):

        result = resolve_algorithm(
            group["engine_version"],
            group["validator_version"],
            group["fingerprints"]
        )

        if result["group_id"] != group_id:
            raise ValueError("Group identity mismatch")

        groups[group_id] = result

    missing_current = {
        key: digest
        for key, digest in
        registry["current_fingerprints"].items()
        if digest not in verified
    }

    return {
        "object_count": len(registry["objects"]),
        "verified_objects": len(verified),
        "invalid_objects": invalid,
        "missing_current_objects": missing_current,
        "groups": groups,
        "object_integrity": (
            "PASS"
            if not invalid and not missing_current
            else "FAIL"
        ),
        "runtime_verified": False
    }


# Luu tru ma nguon thuat toan hien tai vao kho (chi them, khong xoa/ghi de)
def archive_current_sources():
    """Them ban sao nguon cua moi file trong FILE_MAPPING vao objects/ va cap nhat
    file_mapping/current_fingerprints. Object da ton tai duoc kiem tra lai, khong ghi de.
    """
    data = json.loads(REGISTRY_FILE.read_text(encoding="utf-8"))

    if data.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("Unsupported registry schema")

    objects = data.setdefault("objects", {})
    current = {}
    added = []

    for key, relative in sorted(FILE_MAPPING.items()):
        source = BASE_DIR / relative
        digest = sha256_file(source)
        current[key] = digest

        if digest in objects:
            verify_object(digest, data)
            continue

        target_dir = OBJECTS_DIR / digest
        target = target_dir / "source"

        if target.exists():
            raise ValueError(f"Unregistered object exists: {digest}")

        target_dir.mkdir(parents=True, exist_ok=False)
        temp = target_dir / "source.tmp"
        temp.write_bytes(source.read_bytes())

        if sha256_file(temp) != digest:
            temp.unlink()
            raise ValueError(f"Source changed while archiving: {relative}")

        temp.replace(target)

        objects[digest] = {
            "sha256": digest,
            "object_path": f"objects/{digest}/source",
            "size": target.stat().st_size,
            "original_source": relative
        }

        added.append(key)

    data["file_mapping"] = dict(FILE_MAPPING)
    data["current_fingerprints"] = current

    temp_registry = REGISTRY_FILE.with_suffix(".json.tmp")
    temp_registry.write_text(
        json.dumps(data, indent=4, ensure_ascii=False),
        encoding="utf-8"
    )
    temp_registry.replace(REGISTRY_FILE)

    load_registry()

    return {"added": added, "current_fingerprints": current}


if __name__ == "__main__":
    import sys

    if sys.argv[1:] != ["archive"]:
        raise SystemExit("Usage: python -m audit.algorithm_registry archive")

    print(json.dumps(archive_current_sources(), indent=2))
