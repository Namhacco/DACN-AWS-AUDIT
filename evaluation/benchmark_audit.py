
"""Module benchmark hiệu năng thực thi của engine kiểm toán mạng AWS trên tập dữ liệu giả lập."""

import json
import sys
import time
import tempfile
import subprocess
import statistics
import shutil
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent.parent
AUDIT_SCRIPT = BASE_DIR / "audit" / "audit_live_network.py"

TOTAL_GROUPS = 100
RUNS = 5


def create_test_groups():
    """Tạo danh sách ``TOTAL_GROUPS`` Security Group giả lập phục vụ đo hiệu năng.

    Các nhóm xen kẽ giữa cổng 22 (SSH) và 443 (HTTPS) mở công khai ``0.0.0.0/0``
    để đảm bảo mỗi Security Group đều sinh ra một finding khi kiểm toán.

    Trả về:
        Danh sách dictionary mô tả cấu trúc Security Group theo định dạng AWS EC2.
    """
    groups = []

    for i in range(TOTAL_GROUPS):
        port = 22 if i % 2 == 0 else 443

        groups.append({
            "GroupId": f"sg-benchmark-{i:04d}",
            "GroupName": f"benchmark-{i}",
            "VpcId": "vpc-benchmark",
            "IpPermissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": port,
                    "ToPort": port,
                    "IpRanges": [
                        {"CidrIp": "0.0.0.0/0"}
                    ],
                    "Ipv6Ranges": []
                }
            ]
        })

    return groups


def benchmark():
    """Chạy benchmark nhiều lần trong thư mục tạm cô lập, đo thời gian và thông lượng (SG/s).

    Kết quả tổng hợp (tỷ lệ thành công, thời gian trung bình/nhỏ nhất/lớn nhất,
    thông lượng) được lưu vào ``results/testing/benchmark_results.json``.
    """
    if not AUDIT_SCRIPT.is_file():
        raise FileNotFoundError(AUDIT_SCRIPT)

    groups = create_test_groups()
    times = []
    findings_counts = []
    successful_runs = 0

    # Tạo sandbox tạm để tránh ghi đè dữ liệu LIVE thật trong results/live
    with tempfile.TemporaryDirectory() as temp:
        workdir = Path(temp)
        live_dir = workdir / "results" / "live"
        live_dir.mkdir(parents=True)

        # Sao chép script kiểm toán, engine lõi và ground_truth vào thư mục tạm
        script_copy = workdir / "audit" / "audit_live_network.py"
        shutil.copytree(BASE_DIR / "audit", workdir / "audit", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copy2(BASE_DIR / "audit" / "security_audit_engine.py", workdir)
        shutil.copytree(BASE_DIR / "ground_truth", workdir / "ground_truth")

        data = {
            "data_type": "LIVE_AWS",
            "security_groups": groups
        }

        input_file = live_dir / "aws_network_data.json"
        input_file.write_text(
            json.dumps(data, indent=4),
            encoding="utf-8"
        )

        output_file = live_dir / "network_audit_results.json"

        for run in range(1, RUNS + 1):
            # Xóa tệp kết quả từ lượt chạy trước để đảm bảo đo đúng sản phẩm của lượt hiện tại
            if output_file.exists():
                output_file.unlink()

            start = time.perf_counter()

            process = subprocess.run(
                [sys.executable, str(script_copy)],
                cwd=workdir,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace"
            )

            elapsed = time.perf_counter() - start

            if process.returncode != 0:
                print(f"Run {run}: FAILED")
                print(process.stderr)
                continue

            if not output_file.is_file():
                print(f"Run {run}: Missing output")
                continue

            try:
                findings = json.loads(
                    output_file.read_text(encoding="utf-8")
                )

                if not isinstance(findings, list):
                    raise ValueError("Invalid findings")

                # Mỗi Security Group giả lập đều có 1 rule public nên số findings phải bằng TOTAL_GROUPS
                if len(findings) != TOTAL_GROUPS:
                    raise ValueError(
                        "Unexpected findings count"
                    )

            except (OSError, ValueError):
                print(f"Run {run}: Invalid output")
                continue

            successful_runs += 1
            times.append(elapsed)
            findings_counts.append(len(findings))

            print(
                f"Run {run}: "
                f"{elapsed:.4f}s | "
                f"Findings: {len(findings)}"
            )

    if not times:
        raise RuntimeError("Tat ca lan chay deu that bai.")

    # Tính các chỉ số thống kê thời gian thực thi và thông lượng xử lý (Security Group / giây)
    avg_time = statistics.mean(times)
    min_time = min(times)
    max_time = max(times)

    throughput = TOTAL_GROUPS / avg_time
    success_rate = successful_runs / RUNS * 100

    result = {
        "test_type": "synthetic_benchmark",
        "tested_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "security_groups": TOTAL_GROUPS,
        "planned_runs": RUNS,
        "successful_runs": successful_runs,
        "success_rate_percent": round(success_rate, 2),
        "average_time_seconds": round(avg_time, 6),
        "minimum_time_seconds": round(min_time, 6),
        "maximum_time_seconds": round(max_time, 6),
        "throughput_groups_per_second": round(
            throughput, 2
        ),
        "execution_times": times,
        "findings_counts": findings_counts
    }

    output_dir = BASE_DIR / "results" / "testing"
    output_dir.mkdir(parents=True, exist_ok=True)

    result_file = output_dir / "benchmark_results.json"
    result_file.write_text(
        json.dumps(result, indent=4),
        encoding="utf-8"
    )

    print("\n===== AWS AUDIT BENCHMARK =====")
    print("Security Groups:", TOTAL_GROUPS)
    print("Successful runs:", successful_runs)
    print("Success Rate:", f"{success_rate:.2f}%")
    print("Average Time:", f"{avg_time:.4f}s")
    print("Min Time:", f"{min_time:.4f}s")
    print("Max Time:", f"{max_time:.4f}s")
    print("Throughput:", f"{throughput:.2f} SG/s")
    print("Saved to:", result_file)


if __name__ == "__main__":
    try:
        benchmark()
    except (
        OSError,
        ValueError,
        RuntimeError
    ) as error:
        print("BENCHMARK ERROR:", error)
        sys.exit(1)
