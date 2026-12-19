"""Module tổng hợp báo cáo thực nghiệm (Experiment Report) cho Hệ thống Kiểm toán Bảo mật AWS.

Đọc các kết quả thử nghiệm (độ chính xác, benchmark hiệu năng, kiểm thử toàn hệ thống)
cùng dữ liệu chạy TEST/LIVE, đối chiếu tính nhất quán và xuất ra `experiment_report.html`
kèm `experiment_summary.json`.
"""

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))


import json
from pathlib import Path
from html import escape
from datetime import datetime
from collections import Counter

BASE = Path(__file__).resolve().parent.parent
RESULTS = BASE / "results"
TESTING = RESULTS / "testing"


def read_json(path):
    """Đọc và parse file JSON theo mã hóa UTF-8."""
    return json.loads(
        path.read_text(encoding="utf-8")
    )


def e(value):
    """Escape chuỗi trước khi đưa vào HTML để ngăn chặn lỗi hiển thị hoặc XSS."""
    return escape(str(value), quote=True)


def percent(value):
    """Định dạng tỷ lệ thập phân (0..1) thành chuỗi phần trăm hai chữ số thập phân."""
    return f"{value * 100:.2f}%"


def table(headers, rows):
    """Dựng bảng HTML chuẩn từ danh sách tiêu đề cột và các dòng dữ liệu."""
    head = "".join(
        f"<th>{e(x)}</th>" for x in headers
    )

    body = "".join(
        "<tr>" +
        "".join(f"<td>{e(x)}</td>" for x in row) +
        "</tr>"
        for row in rows
    )

    return (
        f"<table><thead><tr>{head}</tr></thead>"
        f"<tbody>{body}</tbody></table>"
    )


def bar(label, value, maximum, unit=""):
    """Tạo thanh biểu đồ ngang HTML có giới hạn độ rộng trong khoảng [0%, 100%]."""
    width = value / maximum * 100 if maximum else 0
    width = max(0, min(100, width))

    return f"""
    <p>{e(label)}: <strong>
    {value:.4f} {e(unit)}</strong></p>
    <div class="track">
        <div class="bar"
        style="width:{width:.2f}%"></div>
    </div>
    """


def load_mode(mode):
    """Tải và kiểm tra chéo kết quả pipeline, AI và validation theo chế độ (`TEST` hoặc `LIVE`)."""
    folder = RESULTS / mode.lower()

    pipeline = read_json(
        folder / "structured_pipeline_summary.json"
    )

    ai = read_json(
        folder / "ai_structured.json"
    )

    validation = read_json(
        folder / "ai_structured_validation.json"
    )

    # Đảm bảo cả 3 file kết quả đều thuộc cùng một chế độ và pipeline đã hoàn thành
    if any(
        x.get("mode") != mode
        for x in [pipeline, ai, validation]
    ):
        raise ValueError(f"{mode}: Mode mismatch")

    if pipeline["overall_status"] != "SUCCESS":
        raise ValueError(f"{mode}: Pipeline failed")

    analyses = ai["analyses"]
    checks = validation["results"]

    # Đối chiếu tập cặp (group_id, port) giữa đầu ra AI và kết quả kiểm chứng
    ai_keys = Counter(
        (str(x["group_id"]), str(x["port"]))
        for x in analyses
    )

    check_keys = Counter(
        (str(x["group_id"]), str(x["port"]))
        for x in checks
    )

    if ai_keys != check_keys:
        raise ValueError(f"{mode}: Finding mismatch")

    severity = Counter(
        x["severity"] for x in analyses
    )

    status = Counter(
        x["status"] for x in checks
    )

    total = len(analyses)

    return {
        "mode": mode,
        "total": total,
        "high": severity["HIGH"],
        "info": severity["INFO"],
        "pass": status["PASS"],
        "review": status["REVIEW"],
        "fail": status["FAIL"],
        "pass_rate": (
            percent(status["PASS"] / total)
            if total else "N/A"
        ),
        "duration": pipeline["total_duration_seconds"],
        "executed_at": pipeline["executed_at_utc"],
        "status": pipeline["overall_status"]
    }


def main():
    """Tổng hợp số liệu thực nghiệm, dựng báo cáo HTML và lưu file JSON tóm tắt."""
    # Đọc các kết quả thử nghiệm và inventory LIVE AWS
    accuracy = read_json(
        TESTING / "accuracy_results.json"
    )

    benchmark = read_json(
        TESTING / "benchmark_results.json"
    )

    system = read_json(
        TESTING / "full_system_test_results.json"
    )

    inventory = read_json(
        RESULTS / "live/aws_network_data.json"
    )

    if inventory.get("data_type") != "LIVE_AWS":
        raise ValueError("Invalid LIVE inventory")

    test = load_mode("TEST")
    live = load_mode("LIVE")

    # Tạo các bảng và biểu đồ HTML cho từng nhóm chỉ số thực nghiệm
    accuracy_table = table(
        ["Metric", "Result"],
        [
            ["Expected findings",
             accuracy["expected_findings"]],
            ["Actual findings",
             accuracy["actual_findings"]],
            ["True Positive", accuracy["TP"]],
            ["False Positive", accuracy["FP"]],
            ["False Negative", accuracy["FN"]],
            ["Precision",
             percent(accuracy["precision"])],
            ["Recall",
             percent(accuracy["recall"])],
            ["F1-score",
             percent(accuracy["f1_score"])]
        ]
    )

    benchmark_table = table(
        ["Metric", "Result"],
        [
            ["Security Groups",
             benchmark["security_groups"]],
            ["Successful runs",
             f'{benchmark["successful_runs"]}/'
             f'{benchmark["planned_runs"]}'],
            ["Average time (s)",
             benchmark["average_time_seconds"]],
            ["Minimum time (s)",
             benchmark["minimum_time_seconds"]],
            ["Maximum time (s)",
             benchmark["maximum_time_seconds"]],
            ["Groups per second",
             benchmark["throughput_groups_per_second"]]
        ]
    )

    comparison_table = table(
        ["Metric", "TEST", "LIVE"],
        [
            ["Total findings",
             test["total"], live["total"]],
            ["HIGH", test["high"], live["high"]],
            ["INFO", test["info"], live["info"]],
            ["AI PASS", test["pass"], live["pass"]],
            ["AI REVIEW",
             test["review"], live["review"]],
            ["AI FAIL", test["fail"], live["fail"]],
            ["Rule Pass Rate",
             test["pass_rate"], live["pass_rate"]],
            ["Duration (s)",
             test["duration"], live["duration"]],
            ["Pipeline status",
             test["status"], live["status"]],
            ["Executed at UTC",
             test["executed_at"], live["executed_at"]]
        ]
    )

    system_table = table(
        ["ID", "Test", "Status", "Duration (s)"],
        [
            [
                item["test_id"],
                item["name"],
                item["status"],
                item["duration_seconds"]
            ]
            for item in system["results"]
        ]
    )

    times = benchmark["execution_times"]

    benchmark_chart = "".join(
        bar(
            f"Run {i}",
            value,
            max(times),
            "seconds"
        )
        for i, value in enumerate(times, 1)
    )

    maximum = max(
        test["duration"],
        live["duration"]
    )

    pipeline_chart = (
        bar("TEST", test["duration"], maximum, "s")
        + bar("LIVE", live["duration"], maximum, "s")
    )

    generated = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    html = f"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>AWS Audit Experiment Report</title>

<style>
body {{
    font-family: Arial, sans-serif;
    background: #f1f5f9;
    color: #1e293b;
    margin: 0;
}}

header {{
    background: #0f172a;
    color: white;
    padding: 30px;
}}

main {{
    max-width: 1200px;
    margin: auto;
    padding: 24px;
}}

section {{
    background: white;
    padding: 24px;
    margin-bottom: 20px;
    border-radius: 10px;
    border: 1px solid #e2e8f0;
}}

.cards {{
    display: grid;
    grid-template-columns:
        repeat(auto-fit, minmax(180px, 1fr));
    gap: 16px;
    margin-bottom: 24px;
}}

.card {{
    background: white;
    padding: 20px;
    border-radius: 10px;
    border: 1px solid #e2e8f0;
}}

.card h2 {{
    color: #2563eb;
}}

table {{
    width: 100%;
    border-collapse: collapse;
    overflow-wrap: anywhere;
}}

th, td {{
    padding: 12px;
    text-align: left;
    border-bottom: 1px solid #e2e8f0;
}}

th {{
    background: #0f172a;
    color: white;
}}

.track {{
    background: #e2e8f0;
    height: 24px;
    border-radius: 5px;
    overflow: hidden;
}}

.bar {{
    height: 100%;
    background: #2563eb;
}}

.notice {{
    border-left: 5px solid #f59e0b;
    background: #fff7ed;
}}

@media print {{
    body {{ background: white; }}
    tr {{ break-inside: avoid; }}
    .bar {{
        print-color-adjust: exact;
        -webkit-print-color-adjust: exact;
    }}
}}
</style>
</head>

<body>

<header>
<h1>AWS Security Audit - Experiment Report</h1>
<p>Python | Boto3 | Ollama Qwen2.5:3b</p>
<p>Generated: {e(generated)}</p>
</header>

<main>

<div class="cards">

<div class="card">
Precision
<h2>{percent(accuracy["precision"])}</h2>
</div>

<div class="card">
Recall
<h2>{percent(accuracy["recall"])}</h2>
</div>

<div class="card">
F1-score
<h2>{percent(accuracy["f1_score"])}</h2>
</div>

<div class="card">
System Tests
<h2>{system["passed"]}/{system["total_tests"]}</h2>
</div>

<div class="card">
Average Audit Time
<h2>{benchmark["average_time_seconds"]:.4f}s</h2>
</div>

</div>

<section>
<h2>1. Detection Accuracy</h2>
{accuracy_table}
</section>

<section>
<h2>2. Performance Benchmark</h2>
{benchmark_table}
<h3>Execution Time by Run</h3>
{benchmark_chart}
</section>

<section>
<h2>3. Full System Testing</h2>
<p>PASS: {system["passed"]} |
FAIL: {system["failed"]} |
SKIP: {system["skipped"]}</p>
<p>Total time:
{system["total_duration_seconds"]} seconds</p>
{system_table}
</section>

<section>
<h2>4. TEST and LIVE Comparison</h2>
{comparison_table}

<h3>LIVE Inventory</h3>
<p>VPCs: {len(inventory["vpcs"])}</p>
<p>Security Groups:
{len(inventory["security_groups"])}</p>

<h3>Pipeline Execution Time</h3>
{pipeline_chart}
</section>

<section class="notice">
<h2>5. Evaluation Limitations</h2>

<p>Accuracy metrics apply only to the
synthetic integration dataset.</p>

<p>The benchmark measures the audit engine,
not the complete AWS and AI pipeline.</p>

<p>AI validation is rule-based and does not
guarantee semantic correctness.</p>

<p>Zero LIVE findings do not prove that
the AWS environment is fully secure.</p>

<p>TEST and LIVE workloads are different.
Their execution times are not directly
comparable as a controlled benchmark.</p>

<p>Reports aggregate existing result files.
A common Run ID has not been verified.</p>

</section>

</main>
</body>
</html>
"""

    # Xuất file báo cáo HTML và bản tóm tắt JSON vào thư mục results/experiments
    output_dir = RESULTS / "experiments"
    output_dir.mkdir(parents=True, exist_ok=True)

    output = output_dir / "experiment_report.html"

    output.write_text(html, encoding="utf-8")

    summary = {
        "generated_at": generated,
        "accuracy": accuracy,
        "benchmark": benchmark,
        "system_testing": system,
        "test": test,
        "live": live,
        "live_inventory": {
            "vpcs": len(inventory["vpcs"]),
            "security_groups": len(
                inventory["security_groups"]
            )
        }
    }

    summary_file = (
        output_dir / "experiment_summary.json"
    )

    summary_file.write_text(
        json.dumps(summary, indent=4),
        encoding="utf-8"
    )

    print("===== EXPERIMENT REPORT =====")
    print("Precision:", percent(accuracy["precision"]))
    print("Recall:", percent(accuracy["recall"]))
    print("F1-score:", percent(accuracy["f1_score"]))
    print("System tests:",
          system["passed"], "/", system["total_tests"])
    print("HTML:", output)
    print("JSON:", summary_file)
    print("EXPERIMENT REPORT COMPLETED")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError) as error:
        print("EXPERIMENT REPORT ERROR:", error)
        raise SystemExit(1)
