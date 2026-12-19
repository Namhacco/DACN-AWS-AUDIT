
"""Module đánh giá độ chính xác (Precision, Recall, F1-score) của engine kiểm toán mạng trên tập kịch bản tổng hợp."""

import json
import sys
import tempfile
import subprocess
import shutil
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
AUDIT_SCRIPT = BASE_DIR / "audit" / "audit_live_network.py"

PORTS = {
    22: "SSH",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
    80: "HTTP",
    443: "HTTPS"
}


def make_group(name, protocol, start=None,
               end=None, cidr=None, ipv6=None):
    """Tạo đối tượng Security Group giả lập với một quy tắc inbound duy nhất phục vụ kiểm thử độ chính xác."""
    rule = {
        "IpProtocol": protocol,
        "IpRanges": [],
        "Ipv6Ranges": []
    }

    if start is not None:
        rule["FromPort"] = start

    if end is not None:
        rule["ToPort"] = end

    if cidr:
        rule["IpRanges"].append({"CidrIp": cidr})

    if ipv6:
        rule["Ipv6Ranges"].append({"CidrIpv6": ipv6})

    return {
        "GroupId": name,
        "GroupName": name,
        "VpcId": "vpc-test",
        "IpPermissions": [rule]
    }


def evaluate():
    """Chạy kiểm toán trên tập Security Group mẫu và tính TP, FP, FN, Precision, Recall, F1-score.

    Tập dữ liệu tổng hợp gồm cả các ca dương tính (IPv4 ``0.0.0.0/0``, IPv6 ``::/0``,
    dải cổng chứa cổng nhạy cảm, giao thức ``-1`` tất cả cổng/giao thức) và các ca âm tính
    (CIDR nội bộ ``10.0.0.0/8``, giao thức UDP không thuộc phạm vi TCP, nhóm rỗng).
    Kết quả được lưu tại ``results/testing/accuracy_results.json``.
    """
    groups = [
        make_group("sg-ssh", "tcp", 22, 22, "0.0.0.0/0"),
        make_group("sg-rdp", "tcp", 3389, 3389, "0.0.0.0/0"),
        make_group("sg-mysql", "tcp", 3306, 3306, "0.0.0.0/0"),
        make_group("sg-pg", "tcp", 5432, 5432, ipv6="::/0"),
        make_group("sg-https", "tcp", 443, 443, "0.0.0.0/0"),
        make_group("sg-private", "tcp", 22, 22, "10.0.0.0/8"),
        make_group("sg-range", "tcp", 20, 25, "0.0.0.0/0"),
        make_group("sg-all", "-1", cidr="0.0.0.0/0"),
        make_group("sg-udp", "udp", 22, 22, "0.0.0.0/0"),
        {
            "GroupId": "sg-empty",
            "GroupName": "sg-empty",
            "VpcId": "vpc-test",
            "IpPermissions": []
        }
    ]

    # Nhan ky vong duoc xac dinh truoc
    expected = {
        ("sg-ssh", 22),
        ("sg-rdp", 3389),
        ("sg-mysql", 3306),
        ("sg-pg", 5432),
        ("sg-https", 443),
        ("sg-range", 22)
    }

    # Quy tắc IpProtocol='-1' mở mọi cổng nên phải phát hiện toàn bộ các cổng giám sát trong PORTS
    for port in PORTS:
        expected.add(("sg-all", port))

    if not AUDIT_SCRIPT.is_file():
        raise FileNotFoundError(AUDIT_SCRIPT)

    # Cô lập quá trình chạy thử trong thư mục tạm để không ghi đè dữ liệu LIVE thật
    with tempfile.TemporaryDirectory() as temp:
        workdir = Path(temp)
        live_dir = workdir / "results" / "live"
        live_dir.mkdir(parents=True)

        data = {
            "data_type": "LIVE_AWS",
            "security_groups": groups
        }

        input_file = live_dir / "aws_network_data.json"
        input_file.write_text(
            json.dumps(data, indent=4),
            encoding="utf-8"
        )

        # Chay ban sao cua audit engine
        script_copy = workdir / "audit" / "audit_live_network.py"
        script_copy.parent.mkdir(parents=True)
        shutil.copy2(BASE_DIR / "audit" / "security_audit_engine.py", workdir)
        shutil.copytree(BASE_DIR / "ground_truth", workdir / "ground_truth")
        script_copy.write_bytes(AUDIT_SCRIPT.read_bytes())

        process = subprocess.run(
            [sys.executable, str(script_copy)],
            cwd=workdir,
            capture_output=True,
            text=True
        )

        if process.returncode != 0:
            raise RuntimeError(
                process.stdout + process.stderr
            )

        output_file = live_dir / "network_audit_results.json"

        if not output_file.is_file():
            raise FileNotFoundError(output_file)

        findings = json.loads(
            output_file.read_text(encoding="utf-8")
        )

    # Chuẩn hóa tập cặp (GroupId, Port) thực tế để đối chiếu tập hợp với nhãn kỳ vọng
    actual = {
        (item["GroupId"], item["Port"])
        for item in findings
    }

    tp = len(actual & expected)
    fp = len(actual - expected)
    fn = len(expected - actual)

    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0

    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall else 0
    )

    result = {
        "test_type": "synthetic_integration",
        "expected_findings": len(expected),
        "actual_findings": len(actual),
        "TP": tp,
        "FP": fp,
        "FN": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "false_positives": sorted(
            [list(x) for x in actual - expected]
        ),
        "false_negatives": sorted(
            [list(x) for x in expected - actual]
        )
    }

    output_dir = BASE_DIR / "results" / "testing"
    output_dir.mkdir(parents=True, exist_ok=True)

    output_file = output_dir / "accuracy_results.json"
    output_file.write_text(
        json.dumps(result, indent=4),
        encoding="utf-8"
    )

    print("===== AWS AUDIT ACCURACY =====")
    print("Expected:", len(expected))
    print("Actual:", len(actual))
    print("TP:", tp)
    print("FP:", fp)
    print("FN:", fn)
    print("Precision:", f"{precision:.2%}")
    print("Recall:", f"{recall:.2%}")
    print("F1-score:", f"{f1:.2%}")
    print("Saved to:", output_file)


if __name__ == "__main__":
    try:
        evaluate()
    except (OSError, ValueError, KeyError,
            RuntimeError, TypeError) as error:
        print("LOI DANH GIA:", error)
        sys.exit(1)
