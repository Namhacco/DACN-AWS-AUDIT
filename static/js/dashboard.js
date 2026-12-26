
/**
 * Quản lý trang Tổng quan hệ thống (/).
 * Tải dữ liệu snapshot AWS mới nhất từ /api/dashboard, hiển thị biểu đồ phân bố
 * mức độ rủi ro và kết quả AI, đồng thời kích hoạt và theo dõi tiến trình kiểm toán AWS.
 */

/**
 * Gán nội dung văn bản cho phần tử DOM theo ID.
 * @param {string} id - ID phần tử DOM.
 * @param {*} value - Giá trị cần hiển thị.
 */
function setText(id, value) {
    document.getElementById(id).textContent = value;
}


/**
 * Vẽ biểu đồ thanh ngang (horizontal bar chart) vào container chỉ định.
 * @param {string} containerId - ID của phần tử chứa biểu đồ.
 * @param {Array<{label: string, value: number, color: string}>} items - Dữ liệu từng thanh.
 * @param {number} total - Tổng số dùng để tính phần trăm độ rộng thanh.
 */
function renderBars(containerId, items, total) {
    const container = document.getElementById(containerId);

    container.replaceChildren();

    items.forEach(item => {
        const row = document.createElement("div");
        row.className = "chart-row";

        const label = document.createElement("span");
        label.className = "chart-label";
        label.textContent = item.label;

        const track = document.createElement("div");
        track.className = "chart-track";

        const fill = document.createElement("div");
        fill.className = "chart-fill";

        const percent = total > 0
            ? item.value / total * 100
            : 0;

        fill.style.width = `${percent}%`;
        fill.style.backgroundColor = item.color;

        const value = document.createElement("span");
        value.className = "chart-value";
        value.textContent = item.value;

        track.appendChild(fill);

        row.append(label, track, value);
        container.appendChild(row);
    });
}


/**
 * Gọi API /api/dashboard để tải thông tin tổng quan snapshot đang hoạt động
 * và cập nhật thẻ thống kê, phiên bản thuật toán, biểu đồ rủi ro và kết quả AI.
 */
async function loadDashboard() {
    try {
        const response = await fetch("/api/dashboard", {
            cache: "no-store"
        });

        const result = await response.json();

        if (!response.ok || result.status !== "SUCCESS") {
            throw new Error(
                result.message || "Không thể tải dữ liệu."
            );
        }

        const data = result.data;

        // Xác thực tổ hợp phiên bản Audit Engine và AI Validator được hỗ trợ
        const engineVersion = data.audit_engine_version;

        if (!["2.0", "3.0"].includes(engineVersion)) {
            throw new Error("Unsupported audit engine version");
        }

        const validatorVersion =
            data.ai_validator_version;

        const supportedVersions = [
            "2.0/2.1",
            "3.0/2.1",
            "3.0/3.0",
            "3.0/3.1"
        ];

        if (!supportedVersions.includes(
            engineVersion + "/" + validatorVersion
        )) {
            throw new Error(
                "Unsupported engine and validator combination"
            );
        }

        const aiGroundTruthVersion =
            String(validatorVersion).startsWith("3.")
                ? "3.0"
                : "2.0";

        // Engine 3.0 sử dụng calculated_severity và các thẻ điểm rủi ro tính toán
        const isV3 = engineVersion === "3.0";

        const severity = isV3
            ? data.audit.calculated_severity
            : data.audit.severity;

        if (!severity) {
            throw new Error("Missing severity statistics");
        }

        setText("audit-engine-version", engineVersion);
        setText("ground-truth-version", engineVersion);

        setText(
            "ai-validator-version",
            validatorVersion
        );

        setText(
            "ai-ground-truth-version",
            aiGroundTruthVersion
        );

        const riskCards = document.getElementById(
            "calculated-risk-cards"
        );

        riskCards.hidden = !isV3;
        riskCards.style.display = isV3 ? "" : "none";

        const formatScore = value =>
            value == null ? "--" : `${value}/100`;

        setText(
            "average-risk-score",
            isV3
                ? formatScore(data.audit.risk_score_average)
                : "--"
        );

        setText(
            "maximum-risk-score",
            isV3
                ? formatScore(data.audit.risk_score_max)
                : "--"
        );

        setText(
            "context-review-count",
            isV3
                ? `${data.audit.context_review_count}/${data.audit.total_findings}`
                : "--"
        );

        setText(
            "risk-model-note",
            isV3
                ? "Ground Truth 3.0 - Risk Model 1.1 (PROVISIONAL). "
                    + "\u0110i\u1ec3m r\u1ee7i ro n\u1ed9i b\u1ed9, kh\u00f4ng ph\u1ea3i CVSS."
                : "Ground Truth 2.0 - Legacy risk scoring."
        );


        setText("vpc-count", data.resources.vpcs);
        setText("sg-count", data.resources.security_groups);
        setText("finding-count", data.audit.total_findings);
        setText("critical-count", severity.CRITICAL);

        setText("region", data.region);
        setText("run-id", data.run_id);
        setText("integrity", data.integrity);

        const collectedAt = new Date(data.collected_at);

        setText(
            "collected-at",
            collectedAt.toLocaleString("vi-VN")
        );

        const severityItems = [
            {
                label: "Nghi\u00eam tr\u1ecdng",
                value: severity.CRITICAL,
                color: "#dc2626"
            },
            {
                label: "Cao",
                value: severity.HIGH,
                color: "#ea580c"
            }
        ];

        if (isV3) {
            severityItems.push(
                {
                    label: "Trung b\u00ecnh",
                    value: severity.MEDIUM,
                    color: "#ca8a04"
                },
                {
                    label: "Th\u1ea5p",
                    value: severity.LOW,
                    color: "#16a34a"
                }
            );
        } else {
            severityItems.push({
                label: "C\u1ea7n xem x\u00e9t",
                value: severity.REVIEW,
                color: "#ca8a04"
            });
        }

        severityItems.push({
            label: "Th\u00f4ng tin",
            value: severity.INFO,
            color: "#2563eb"
        });

        renderBars(
            "severity-chart",
            severityItems,
            data.audit.total_findings
        );

        setText(
            "reaudit-summary",
            "S\u1eed d\u1ee5ng m\u1ee5c L\u1ecbch s\u1eed ki\u1ec3m to\u00e1n v\u00e0 T\u00e1i ki\u1ec3m to\u00e1n "
            + "\u0111\u1ec3 so s\u00e1nh c\u00e1c Snapshot t\u01b0\u01a1ng th\u00edch."
        );

        renderBars("ai-chart", [
            {
                label: "AI đạt kiểm chứng",
                value: data.ai.pass,
                color: "#16a34a"
            },
            {
                label: "Cần xem xét",
                value: data.ai.review,
                color: "#ca8a04"
            },
            {
                label: "Không đạt",
                value: data.ai.fail,
                color: "#dc2626"
            }
        ], data.ai.pass + data.ai.review + data.ai.fail);

        setText(
            "ai-pass-rate",
            data.ai.pass_rate.toFixed(2) + "%"
        );

        const statusLabels = {
            PASS: "AI đạt kiểm chứng",
            REVIEW: "Cần xem xét",
            FAIL: "Không đạt"
        };

        setText(
            "ai-status",
            statusLabels[data.ai.overall_status]
                || data.ai.overall_status
        );

        setText(
            "connection-status",
            "Đã tải Snapshot AWS"
        );

    } catch (error) {
        console.error(error);

        const status = document.getElementById(
            "connection-status"
        );

        status.textContent = "Lỗi tải dữ liệu";
        status.style.color = "#dc2626";

        setText("data-error", error.message);
    }
}


document.addEventListener(
    "DOMContentLoaded",
    loadDashboard
);

// Cờ ngăn người dùng kích hoạt nhiều tiến trình kiểm toán cùng lúc
let auditBusy = false;


/**
 * Hàm tiện ích gửi HTTP request phục vụ tiến trình kiểm toán (bắt đầu/theo dõi)
 * và chuẩn hóa kiểm tra kết quả JSON từ backend.
 * @param {string} url - Đường dẫn API.
 * @param {RequestInit} options - Tùy chọn fetch.
 * @returns {Promise<Object>} Payload JSON trả về khi thành công.
 */
async function auditRequest(url, options = {}) {

    const response = await fetch(url, {
        cache: "no-store",
        ...options
    });

    const result = await response.json();

    if (!response.ok || result.status !== "SUCCESS") {
        const error = new Error(
            result.message || "Yêu cầu thất bại."
        );
        error.status = response.status;
        throw error;
    }

    return result;
}


/**
 * Cập nhật thanh tiến trình, bước hiện tại và trạng thái nút "Chạy kiểm toán AWS".
 * @param {Object} state - Trạng thái tiến trình từ /api/audit/status.
 */
function renderAuditProgress(state) {

    setText("audit-message", state.message);

    setText(
        "audit-step",
        `Công đoạn: ${state.current_step}/${state.total_steps}`
    );

    setText(
        "audit-percent",
        state.progress + "%"
    );

    const fill = document.getElementById(
        "audit-progress-fill"
    );

    fill.style.width = state.progress + "%";

    const colors = {
        IDLE: "#94a3b8",
        RUNNING: "#2563eb",
        SUCCESS: "#16a34a",
        FAILED: "#dc2626"
    };

    fill.style.backgroundColor =
        colors[state.status] || "#2563eb";

    setText("audit-error", state.error || "");

    const button = document.getElementById(
        "audit-button"
    );

    button.disabled =
        auditBusy || state.status === "RUNNING";

    button.textContent =
        state.status === "RUNNING"
            ? "Đang kiểm toán..."
            : "Chạy kiểm toán AWS";
}


/**
 * Thăm dò (polling) trạng thái tiến trình kiểm toán AWS mỗi 2 giây khi đang RUNNING,
 * tự động làm mới dashboard khi hoàn thành thành công.
 */
async function monitorAudit() {

    const button = document.getElementById(
        "audit-button"
    );

    try {

        const result = await auditRequest(
            "/api/audit/status"
        );

        const state = result.data;

        renderAuditProgress(state);

        // Tiếp tục polling nếu pipeline kiểm toán vẫn đang chạy trên nền
        if (state.status === "RUNNING") {

            setTimeout(monitorAudit, 2000);

            return;
        }

        auditBusy = false;

        if (state.status === "SUCCESS") {

            await loadDashboard();

            setText(
                "audit-message",
                "Kiểm toán hoàn thành. Snapshot mới: "
                + state.run_id
            );
        }

        button.disabled = false;

    } catch (error) {

        button.disabled = true;

        setText(
            "audit-error",
            "Không thể lấy trạng thái: "
            + error.message
        );

        // Hết phiên / không có quyền: dừng hẳn, thử lại vô ích.
        if (error.status === 401 || error.status === 403) {
            return;
        }

        // Thử kết nối lại sau 5 giây nếu mất kết nối tạm thời
        setTimeout(monitorAudit, 5000);
    }
}


/**
 * Khởi chạy một phiên kiểm toán AWS mới qua POST /api/audit/start
 * và bắt đầu theo dõi tiến trình.
 */
async function startWebAudit() {

    if (auditBusy) {
        return;
    }


    auditBusy = true;

    const button = document.getElementById(
        "audit-button"
    );

    button.disabled = true;

    setText("audit-error", "");
    setText("audit-message", "Đang khởi tạo...");

    try {

        await auditRequest("/api/audit/start", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({})
        });

    } catch (error) {

        setText("audit-error", error.message);

    }

    await monitorAudit();
}


document.addEventListener(
    "DOMContentLoaded",
    () => {

        document.getElementById(
            "audit-button"
        ).addEventListener(
            "click",
            startWebAudit
        );

        monitorAudit();
    }
);
