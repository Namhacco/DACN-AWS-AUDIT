"""Công cụ đóng gói bản phát hành (ZIP) cho AWS Security Audit System kèm kiểm tra bảo mật và toàn vẹn tệp."""

from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED
from datetime import datetime
import re

BASE = Path(__file__).resolve().parent.parent
OUTPUT = BASE / "release"

VERSION = "1.0.0"
ZIP_NAME = f"AWS-Audit-System-v{VERSION}.zip"
ROOT_NAME = "AWS-Audit-System"

REQUIRED_FILES = [
    "main.py",
    "README.md",
    "requirements.txt",
    "start_audit.bat",
    ".gitignore",
    "tools/create_test_data.py",
    "pipeline/run_full_audit.py",
    "pipeline/run_structured_pipeline.py",
    "tests/test_full_system.py",
    "ground_truth/security_ground_truth.json"
]

EXCLUDED_FILES = {
    "main_before_final.py",
    "aws_credentials.py",
    "credentials.py",
    "secrets.py"
}

# Các mẫu regex phát hiện AWS Access Key, Secret Key hoặc Private Key bị lộ trong mã nguồn
SECRET_PATTERNS = [
    r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
    r"(?i)aws_secret_access_key\s*[:=]\s*['\"][^'\"]+['\"]",
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----"
]


def is_allowed(path):
    """Kiểm tra tệp nguồn Python có hợp lệ để đưa vào gói phát hành hay không.

    Loại trừ thư mục, symlink, tệp trong danh sách cấm ``EXCLUDED_FILES``
    và các tệp có chứa ``backup`` trong tên.
    """
    name = path.name.lower()

    if not path.is_file() or path.is_symlink():
        return False

    if name in EXCLUDED_FILES:
        return False

    if "backup" in name:
        return False

    return path.suffix.lower() == ".py"


def check_sensitive_content(path):
    """Quét nội dung tệp để phát hiện thông tin nhạy cảm theo ``SECRET_PATTERNS``.

    Trả về:
        ``True`` nếu tệp an toàn (không khớp mẫu nào), ``False`` nếu nghi ngờ rò rỉ khóa bí mật.
    """
    content = path.read_text(
        encoding="utf-8-sig",
        errors="replace"
    )

    for pattern in SECRET_PATTERNS:
        if re.search(pattern, content):
            return False

    return True


def archive_name(path):
    """Chuyển đổi đường dẫn tuyệt đối trên đĩa thành đường dẫn chuẩn hóa bên trong tệp ZIP."""
    return (
        ROOT_NAME + "/"
        + path.relative_to(BASE).as_posix()
    )


def main():
    """Thực hiện quy trình kiểm tra, rà soát thủ công, đóng gói và xác thực tệp ZIP phát hành."""
    print("===== PROJECT PACKAGING =====")
    print("Version:", VERSION)

    required_paths = set()

    # Check required files
    # Đảm bảo tất cả tệp bắt buộc đều tồn tại và nằm trong thư mục gốc dự án (chống path traversal/symlink)
    for name in REQUIRED_FILES:
        path = BASE / name

        if not path.is_file():
            print("MISSING FILE:", name)
            raise SystemExit(1)

        if path.is_symlink() or not path.resolve().is_relative_to(BASE):
            print("INVALID FILE:", name)
            raise SystemExit(1)

        required_paths.add(path)

    # Select source files
    # Gom các module Python từ thư mục gốc và các gói con cộng với danh sách tệp bắt buộc
    selected = sorted(
        {
            path for path in BASE.iterdir()
            if is_allowed(path)
        }
        | {
            path for path in (BASE / "tests").glob("test_*.py")
            if is_allowed(path)
        }
        | {
            path for path in (BASE / "tools").glob("*.py")
            if is_allowed(path)
        }
        | {
            path for path in (BASE / "evaluation").glob("*.py")
            if is_allowed(path)
        }
        | {
            path for path in (BASE / "reporting").glob("*.py")
            if is_allowed(path)
        }
        | {
            path for path in (BASE / "database").glob("*.py")
            if is_allowed(path)
        }
        | {
            path for path in (BASE / "ai").glob("*.py")
            if is_allowed(path)
        }
        | required_paths
    )

    print("Selected files:", len(selected))
    print()

    # Security checks
    for path in selected:
        if not check_sensitive_content(path):
            print("SECURITY WARNING:", path.name)
            print("Possible sensitive information.")
            print("Packaging stopped.")
            raise SystemExit(1)

    # Manual review
    # Yêu cầu xác nhận thủ công YES trước khi tạo bản nén phát hành
    print("Review the following files:")

    for path in selected:
        print(" -", path.relative_to(BASE).as_posix())

    print()
    print("Check source files for credentials")
    print("and sensitive AWS information.")
    print("Automatic checks are not exhaustive.")

    confirm = input(
        "Confirm manual review (YES): "
    ).strip()

    if confirm != "YES":
        print("Packaging cancelled.")
        return

    OUTPUT.mkdir(parents=True, exist_ok=True)

    zip_path = OUTPUT / ZIP_NAME

    # Create temporary ZIP
    # Ghi ra tệp tạm trước để kiểm định toàn vẹn rồi mới thay thế tệp chính thức
    timestamp = datetime.now().strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    temp_zip = OUTPUT / f"temporary_{timestamp}.zip"

    with ZipFile(
        temp_zip,
        "w",
        compression=ZIP_DEFLATED
    ) as archive:

        for path in selected:
            name = archive_name(path)

            archive.write(
                path,
                arcname=name
            )

            print("ADDED:", name)

    # Validate ZIP integrity and contents
    # Kiểm tra CRC (testzip), đối chiếu danh sách tệp và so khớp byte từng tệp bắt buộc
    with ZipFile(temp_zip, "r") as archive:
        damaged = archive.testzip()

        if damaged:
            print("ZIP VALIDATION FAILED:", damaged)
            raise SystemExit(1)

        entries = set(archive.namelist())

        expected = {
            archive_name(path)
            for path in selected
        }

        missing = expected - entries
        unexpected = entries - expected

        if missing or unexpected:
            print("ZIP CONTENT VALIDATION FAILED")

            for name in sorted(missing):
                print("MISSING:", name)

            for name in sorted(unexpected):
                print("UNEXPECTED:", name)

            raise SystemExit(1)

        # Verify required file contents
        for path in required_paths:
            if archive.read(archive_name(path)) != path.read_bytes():
                print("FILE CONTENT MISMATCH:", path.name)
                raise SystemExit(1)

        total_files = len(entries)

    # Preserve old ZIP
    # Sao lưu bản phát hành cũ (nếu có) vào release/previous_versions trước khi ghi đè
    if zip_path.exists():
        archive_dir = OUTPUT / "previous_versions"
        archive_dir.mkdir(exist_ok=True)

        old_zip = archive_dir / (
            f"AWS-Audit-System-v{VERSION}"
            f"-{timestamp}.zip"
        )

        zip_path.rename(old_zip)

        print()
        print("OLD ZIP BACKED UP:", old_zip)

    # Publish verified ZIP
    temp_zip.rename(zip_path)

    size_kb = zip_path.stat().st_size / 1024

    print()
    print("===== REQUIRED FILE CHECK =====")

    for name in REQUIRED_FILES:
        print("PASS:", name)

    print()
    print("===== RELEASE SUMMARY =====")
    print("Version:", VERSION)
    print("Files:", total_files)
    print(f"Size: {size_kb:.2f} KB")
    print("Created:", datetime.now())
    print("Output:", zip_path)
    print("ZIP INTEGRITY: PASS")
    print("ZIP CONTENT VALIDATION: PASS")
    print("REQUIRED FILES: PASS")
    print("PACKAGING COMPLETED")


if __name__ == "__main__":
    main()