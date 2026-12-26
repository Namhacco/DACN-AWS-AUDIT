/**
 * Quản lý trang Cảnh báo bảo mật AWS (/alerts).
 * Tải danh sách cảnh báo từ API, lọc theo từ khóa/mức độ/trạng thái,
 * hiển thị chi tiết và gửi yêu cầu xác nhận cảnh báo.
 */
"use strict";

// Trạng thái toàn cục của trang cảnh báo
let alerts = [];
let selectedAlertId = null;
let acknowledging = false;

/**
 * Gán nội dung văn bản an toàn cho phần tử DOM theo ID.
 * @param {string} id - ID phần tử DOM cần cập nhật.
 * @param {*} value - Giá trị hiển thị (mặc định "--" nếu null/undefined).
 */
function setText(id, value) {
    document.getElementById(id).textContent = value ?? "--";
}

/**
 * Định dạng chuỗi thời gian ISO sang múi giờ Việt Nam (Asia/Ho_Chi_Minh).
 * @param {string} value - Chuỗi ngày giờ đầu vào.
 * @returns {string} Ngày giờ đã định dạng hoặc "--" nếu không hợp lệ.
 */
function formatDate(value) {

    if (!value) {
        return "--";
    }

    const date = new Date(value);

    if (Number.isNaN(date.getTime())) {
        return "--";
    }

    return date.toLocaleString("vi-VN", {
        timeZone: "Asia/Ho_Chi_Minh"
    });
}

/**
 * Chuyển mã trạng thái cảnh báo sang nhãn tiếng Việt.
 * @param {string} status - Mã trạng thái ("NEW" hoặc "ACKNOWLEDGED").
 * @returns {string} Nhãn hiển thị tương ứng.
 */
function statusLabel(status) {

    const labels = {
        NEW: "Chưa xác nhận",
        ACKNOWLEDGED: "Đã xác nhận"
    };

    return labels[status] || status;
}

/**
 * Trả về mã màu tương ứng với mức độ nghiêm trọng của cảnh báo.
 * @param {string} severity - Mức độ ("CRITICAL" hoặc "HIGH").
 * @returns {string} Mã màu CSS hex.
 */
function severityLabel(severity) {

    return { CRITICAL: "Nghiêm trọng", HIGH: "Cao" }[severity] || severity;
}

function severityColor(severity) {

    return severity === "CRITICAL"
        ? "#dc2626"
        : "#ea580c";
}

/**
 * Tạo và thêm một ô `<td>` vào hàng bảng `<tr>`.
 * @param {HTMLTableRowElement} row - Hàng bảng đích.
 * @param {*} value - Giá trị văn bản của ô.
 * @param {string|null} color - Màu chữ tùy chọn (nếu có sẽ tô đậm).
 * @returns {HTMLTableCellElement} Ô vừa tạo.
 */
function addCell(row, value, color = null) {

    const cell = document.createElement("td");

    cell.textContent = value ?? "--";

    if (color) {
        cell.style.color = color;
        cell.style.fontWeight = "600";
    }

    row.appendChild(cell);

    return cell;
}

// ==================================================
// TAI DU LIEU CANH BAO
// ==================================================

/**
 * Tải danh sách cảnh báo bảo mật từ /api/alerts (không dùng cache),
 * cập nhật các thẻ thống kê và giữ nguyên chi tiết cảnh báo đang chọn nếu còn tồn tại.
 * @returns {Promise<boolean>} True nếu tải dữ liệu thành công.
 */
async function loadAlerts() {

    setText("alerts-status", "Đang tải dữ liệu...");
    setText("alerts-error", "");

    try {

        const response = await fetch("/api/alerts", {
            cache: "no-store"
        });

        const result = await response.json();

        if (!response.ok || result.status !== "SUCCESS") {

            throw new Error(
                result.message ||
                "Không thể tải cảnh báo bảo mật."
            );
        }

        const data = result.data;

        if (!data || !Array.isArray(data.alerts)) {

            throw new Error(
                "Dữ liệu cảnh báo không hợp lệ."
            );
        }

        alerts = data.alerts;

        setText("alerts-source", data.source);
        setText("total-alerts", data.total_alerts);
        setText("critical-count", data.critical_count);
        setText("high-count", data.high_count);
        setText("new-count", data.new_count);

        setText(
            "acknowledged-count",
            data.acknowledged_count
        );

        renderAlerts();

        const selected = alerts.find(
            item => item.alert_id === selectedAlertId
        );

        if (selected) {

            showDetail(selected, false);

        } else {

            selectedAlertId = null;

            document.getElementById(
                "alert-detail"
            ).hidden = true;
        }

        setText(
            "alerts-status",
            "Đã tải cảnh báo bảo mật"
        );

        document.getElementById(
            "alerts-status"
        ).style.color = "#16a34a";

        return true;

    } catch (error) {

        alerts = [];
        selectedAlertId = null;

        renderAlerts();

        [
            "alerts-source",
            "total-alerts",
            "critical-count",
            "high-count",
            "new-count",
            "acknowledged-count"
        ].forEach(id => setText(id, "--"));

        document.getElementById(
            "alert-detail"
        ).hidden = true;

        setText("alerts-status", "Lỗi tải dữ liệu");
        setText("alerts-error", error.message);

        document.getElementById(
            "alerts-status"
        ).style.color = "#dc2626";

        console.error(error);

        return false;
    }
}

// ==================================================
// HIEN THI VA LOC CANH BAO
// ==================================================

/**
 * Lọc danh sách cảnh báo theo từ khóa tìm kiếm, mức độ và trạng thái,
 * sau đó render lại bảng HTML và đính kèm nút "Xem chi tiết".
 */
function renderAlerts() {

    const search = document.getElementById(
        "alerts-search"
    ).value.trim().toLowerCase();

    const severity = document.getElementById(
        "severity-filter"
    ).value;

    const status = document.getElementById(
        "status-filter"
    ).value;

    const filtered = alerts.filter(item => {

        const searchable = [
            item.alert_id,
            item.title,
            item.message,
            item.run_id,
            item.finding_id,
            item.audit_engine_version,
            item.ai_validator_version
        ].join(" ").toLowerCase();

        return (
            searchable.includes(search) &&
            (!severity || item.severity === severity) &&
            (!status || item.status === status)
        );
    });

    const table = document.getElementById(
        "alerts-table"
    );

    table.replaceChildren();

    setText(
        "display-count",
        `Hiển thị ${filtered.length}/${alerts.length} cảnh báo`
    );

    if (filtered.length === 0) {

        const row = document.createElement("tr");
        const cell = document.createElement("td");

        cell.colSpan = 9;

        cell.textContent =
            "Không có cảnh báo phù hợp.";

        cell.style.textAlign = "center";

        row.appendChild(cell);
        table.appendChild(row);

        return;
    }

    filtered.forEach(item => {

        const row = document.createElement("tr");

        addCell(row, item.alert_id);
        addCell(row, item.title);

        addCell(
            row,
            severityLabel(item.severity),
            severityColor(item.severity)
        );

        addCell(
            row,
            item.audit_engine_version
        );

        addCell(
            row,
            item.ai_validator_version
        );

        addCell(row, item.run_id);

        addCell(
            row,
            formatDate(item.created_at)
        );

        addCell(
            row,
            statusLabel(item.status),
            item.status === "NEW"
                ? "#ca8a04"
                : "#16a34a"
        );

        const actionCell = document.createElement("td");

        const button = document.createElement("button");

        button.type = "button";
        button.textContent = "Xem chi tiết";

        button.style.cssText = `
            background:#2563eb;
            color:white;
            border:none;
            border-radius:6px;
            padding:8px 12px;
            cursor:pointer;
            white-space:nowrap;
        `;

        button.addEventListener("click", () => {

            showDetail(item);

        });

        actionCell.appendChild(button);
        row.appendChild(actionCell);
        table.appendChild(row);

    });
}

// ==================================================
// CHI TIET CANH BAO
// ==================================================

/**
 * Hiển thị bảng chi tiết cho một cảnh báo được chọn và cập nhật trạng thái nút xác nhận.
 * @param {Object} item - Dữ liệu cảnh báo.
 * @param {boolean} scroll - Có cuộn trang mượt tới khung chi tiết hay không.
 */
function showDetail(item, scroll = true) {

    selectedAlertId = item.alert_id;

    setText("detail-id", item.alert_id);
    setText("detail-title", item.title);
    setText("detail-severity", severityLabel(item.severity));
    setText(
        "detail-engine-version",
        item.audit_engine_version
    );

    setText(
        "detail-validator-version",
        item.ai_validator_version
    );

    setText("detail-run", item.run_id);
    setText("detail-finding", item.finding_id);

    const findingLink = document.getElementById("open-finding");
    if (findingLink) findingLink.href = `/findings#${encodeURIComponent(item.finding_id)}`;
    setText("detail-status", statusLabel(item.status));
    setText("detail-message", item.message);

    setText(
        "detail-created",
        formatDate(item.created_at)
    );

    setText(
        "detail-acknowledged",
        formatDate(item.acknowledged_at)
    );

    document.getElementById(
        "detail-severity"
    ).style.color = severityColor(item.severity);

    const button = document.getElementById(
        "acknowledge-button"
    );

    button.disabled =
        acknowledging || item.status !== "NEW";

    button.textContent =
        item.status === "ACKNOWLEDGED"
            ? "Đã xác nhận cảnh báo"
            : "Xác nhận cảnh báo";

    button.style.opacity =
        button.disabled ? "0.6" : "1";

    setText("action-message", "");

    const detail = document.getElementById(
        "alert-detail"
    );

    detail.hidden = false;

    if (scroll) {

        detail.scrollIntoView({
            behavior: "smooth",
            block: "start"
        });
    }
}

// ==================================================
// XAC NHAN CANH BAO
// ==================================================

/**
 * Gửi yêu cầu POST tới /api/alerts/<id>/acknowledge để đánh dấu cảnh báo đã xác nhận,
 * sau đó tải lại danh sách cảnh báo mới nhất từ server.
 */
async function acknowledgeAlert() {

    if (acknowledging || selectedAlertId === null) {
        return;
    }

    const item = alerts.find(
        alert => alert.alert_id === selectedAlertId
    );

    if (!item || item.status !== "NEW") {
        return;
    }

    

    const alertId = item.alert_id;

    acknowledging = true;

    const button = document.getElementById(
        "acknowledge-button"
    );

    button.disabled = true;

    setText("action-message", "Đang xác nhận...");

    try {

        const response = await fetch(
            `/api/alerts/${alertId}/acknowledge`,
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({})
            }
        );

        const result = await response.json();

        if (!response.ok || result.status !== "SUCCESS") {

            throw new Error(
                result.message ||
                "Không thể xác nhận cảnh báo."
            );
        }

        const refreshed = await loadAlerts();

        window.SidebarBadges?.refresh();

        if (!refreshed) {
            return;
        }

        if (selectedAlertId === alertId) {

            setText(
                "action-message",
                "Đã xác nhận cảnh báo thành công."
            );

            document.getElementById(
                "action-message"
            ).style.color = "#16a34a";
        }

    } catch (error) {

        if (selectedAlertId === alertId) {

            setText("action-message", error.message);

            document.getElementById(
                "action-message"
            ).style.color = "#dc2626";
        }

        console.error(error);

    } finally {

        acknowledging = false;

        const current = alerts.find(
            alert => alert.alert_id === selectedAlertId
        );

        button.disabled =
            !current || current.status !== "NEW";

        button.style.opacity =
            button.disabled ? "0.6" : "1";
    }
}

// ==================================================
// KHOI TAO GIAO DIEN
// ==================================================

document.addEventListener("DOMContentLoaded", () => {

    document.getElementById(
        "alerts-search"
    ).addEventListener("input", renderAlerts);

    document.getElementById(
        "severity-filter"
    ).addEventListener("change", renderAlerts);

    document.getElementById(
        "status-filter"
    ).addEventListener("change", renderAlerts);

    document.getElementById(
        "refresh-alerts"
    ).addEventListener("click", loadAlerts);

    document.getElementById(
        "acknowledge-button"
    ).addEventListener("click", acknowledgeAlert);

    loadAlerts();

});