
/**
 * Quản lý trang Lịch sử kiểm toán AWS (/history).
 * Tải danh sách snapshot từ /api/history, phân loại trạng thái toàn vẹn
 * (PASS / LEGACY / INVALID), lọc tìm kiếm và hiển thị chi tiết từng phiên.
 */
"use strict";

let snapshots = [];

/**
 * Gán nội dung văn bản cho phần tử DOM theo ID.
 * @param {string} id - ID phần tử DOM.
 * @param {*} value - Giá trị hiển thị (mặc định "--" nếu null/undefined).
 */
function setText(id, value) {
    document.getElementById(id).textContent = value ?? "--";
}

/**
 * Định dạng chuỗi thời gian ISO sang múi giờ Việt Nam (Asia/Ho_Chi_Minh).
 * @param {string} value - Chuỗi ngày giờ đầu vào.
 * @returns {string} Ngày giờ đã định dạng hoặc "--".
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
 * Định dạng tỷ lệ phần trăm AI PASS với 2 chữ số thập phân.
 * @param {*} value - Giá trị số.
 * @returns {string} Chuỗi phần trăm hoặc "--".
 */
function formatRate(value) {

    if (typeof value !== "number") {
        return "--";
    }

    return value.toFixed(2) + "%";
}

/**
 * Xác định trạng thái tổng hợp của snapshot để lọc và tô màu.
 * @param {Object} item - Dữ liệu snapshot.
 * @returns {string} "PASS", "LEGACY" hoặc "INVALID".
 */
function getStatus(item) {

    if (item.integrity === "PASS") {
        return "PASS";
    }

    if (item.snapshot_status === "LEGACY") {
        return "LEGACY";
    }

    return "INVALID";
}

/**
 * Trả về mã màu CSS ứng với trạng thái snapshot.
 * @param {string} status - Trạng thái ("PASS", "LEGACY", "INVALID").
 * @returns {string} Mã màu hex.
 */
function getStatusColor(status) {

    const colors = {
        PASS: "#16a34a",
        LEGACY: "#ca8a04",
        INVALID: "#dc2626"
    };

    return colors[status] || "#64748b";
}

/**
 * Tạo và thêm một ô `<td>` vào hàng bảng `<tr>`.
 * @param {HTMLTableRowElement} row - Hàng đích.
 * @param {*} value - Giá trị hiển thị.
 * @param {string|null} color - Màu chữ tùy chọn.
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

/**
 * Tải lịch sử các phiên kiểm toán từ /api/history và cập nhật thẻ thống kê.
 */
async function loadHistory() {

    setText("history-status", "Đang tải dữ liệu...");
    setText("history-error", "");

    try {

        const response = await fetch("/api/history", {
            cache: "no-store"
        });

                const result = await response.json();

        if (
            !response.ok ||
            result.status === "ERROR"
        ) {

            throw new Error(
                result.message || "Không thể tải lịch sử kiểm toán."
            );
        }

        const data = result.data ?? result;

        if (!Array.isArray(data.snapshots)) {
            throw new Error("Dữ liệu Snapshot không hợp lệ.");
        }

        snapshots = data.snapshots;

        setText("active-run", data.active_run_id);
        setText("total-snapshots", data.total_snapshots);
        setText("verified-count", data.verified_count);
        setText("legacy-count", data.legacy_count);
        setText("invalid-count", data.invalid_count);

        renderHistory();

        setText("history-status", "Đã tải lịch sử kiểm toán");

    } catch (error) {

        snapshots = [];

        renderHistory();

        setText("history-status", "Lỗi tải dữ liệu");
        setText("history-error", error.message);

        document.getElementById(
            "history-status"
        ).style.color = "#dc2626";

        console.error(error);
    }
}

/**
 * Suy ra các phiên bản Engine, Validator và Ground Truth tương ứng của snapshot.
 * Chỉ trả về thông tin Ground Truth khi snapshot đạt PASS và thuộc tổ hợp hỗ trợ.
 * @param {Object} item - Dữ liệu snapshot.
 * @returns {{engine: string, validator: string, auditGT: string, aiGT: string}}
 */
function getVersions(item) {

    if (item.integrity !== "PASS") {
        return {
            engine: "--",
            validator: "--",
            auditGT: "--",
            aiGT: "--"
        };
    }

    const engine = item.audit_engine_version;
    const validator = item.ai_validator_version;

    const supported = [
        "2.0/2.1",
        "3.0/2.1",
        "3.0/3.0",
        "3.0/3.1"
    ];

    if (!supported.includes(engine + "/" + validator)) {
        return {
            engine: engine ?? "--",
            validator: validator ?? "--",
            auditGT: "--",
            aiGT: "--"
        };
    }

    return {
        engine,
        validator,
        auditGT: engine,
        aiGT: String(validator).startsWith("3.") ? "3.0" : "2.0"
    };
}


/**
 * Lọc danh sách snapshot theo từ khóa và trạng thái, sau đó render bảng lịch sử.
 */
function renderHistory() {

    const search = document.getElementById(
        "history-search"
    ).value.trim().toLowerCase();

    const filter = document.getElementById(
        "history-filter"
    ).value;

    const filtered = snapshots.filter(item => {

        const searchable = [
            item.run_id,
            item.region,
            "Engine " + getVersions(item).engine,
            "Validator " + getVersions(item).validator
        ].join(" ").toLowerCase();

        const matchesSearch = searchable.includes(search);

        const matchesFilter =
            !filter || getStatus(item) === filter;

        return matchesSearch && matchesFilter;
    });

    const table = document.getElementById("history-table");

    table.replaceChildren();

    setText(
        "display-count",
        `Hiển thị ${filtered.length}/${snapshots.length} phiên kiểm toán`
    );

    if (filtered.length === 0) {

        const row = document.createElement("tr");
        const cell = document.createElement("td");

        cell.colSpan = 9;
        cell.textContent = "Không có phiên kiểm toán phù hợp.";
        cell.style.textAlign = "center";

        row.appendChild(cell);
        table.appendChild(row);

        return;
    }

    filtered.forEach(item => {

        const row = document.createElement("tr");

        const status = getStatus(item);

        addCell(row, formatDate(item.saved_at));

        // Run ID dai (ngay gio da co o cot Thoi gian) -> hien ma cuoi, day du trong tooltip.
        const runCell = addCell(row, String(item.run_id || "--").split("_").pop());
        runCell.title = item.run_id || "";
        runCell.className = "history-run";
        // Region (luon la vung cua du an) xem trong Chi tiet; van tim kiem duoc theo Region.

        const versions = getVersions(item);

        addCell(row, `${versions.engine} / ${versions.validator}`);
        addCell(row, `${item.total_vpcs ?? "--"} VPC, ${item.total_security_groups ?? "--"} SG`);

        const critical = item.severity?.CRITICAL || 0;

        addCell(
            row,
            critical > 0
                ? `${item.total_findings} (${critical} nghiêm trọng)`
                : item.total_findings,
            critical > 0 ? "#dc2626" : null
        );

        addCell(row, formatRate(item.ai_pass_rate));

        addCell(
            row,
            item.integrity,
            getStatusColor(status)
        );

        addCell(
            row,
            item.is_active
                ? "Đang sử dụng"
                : item.snapshot_status,
            item.is_active
                ? "#16a34a"
                : getStatusColor(status)
        );

        const actionCell = document.createElement("td");

        const button = document.createElement("button");

        button.type = "button";
        button.textContent = "Chi tiết";
        button.className = "history-detail-button";
        button.title = "Xem chi tiết phiên " + item.run_id;

        button.addEventListener("click", () => {
            showDetail(item);
        });

        actionCell.appendChild(button);
        row.appendChild(actionCell);

        table.appendChild(row);
    });
}

/**
 * Hiển thị khung chi tiết của một phiên kiểm toán (phiên bản, phân bố rủi ro, kết quả AI).
 * @param {Object} item - Dữ liệu snapshot được chọn.
 */
function showDetail(item) {

    setText("detail-run", item.run_id);
    setText("detail-region", item.region);

    setText(
        "detail-collected",
        formatDate(item.collected_at)
    );

    setText(
        "detail-saved",
        formatDate(item.saved_at)
    );

    setText("detail-integrity", item.integrity);
    setText("detail-status", item.snapshot_status);

    const versions = getVersions(item);

    setText("detail-engine-version", versions.engine);
    setText("detail-validator-version", versions.validator);
    setText("detail-audit-gt", versions.auditGT);
    setText("detail-ai-gt", versions.aiGT);

    setText(
        "detail-severity-heading",
        versions.engine === "3.0"
            ? "Ph\u00e2n b\u1ed1 r\u1ee7i ro g\u1ed1c (Legacy)"
            : "Ph\u00e2n b\u1ed1 m\u1ee9c \u0111\u1ed9 r\u1ee7i ro"
    );

    setText("detail-critical", item.severity?.CRITICAL);
    setText("detail-high", item.severity?.HIGH);
    setText("detail-review", item.severity?.REVIEW);
    setText("detail-info", item.severity?.INFO);

    setText("detail-ai-pass", item.ai?.PASS);
    setText("detail-ai-review", item.ai?.REVIEW);
    setText("detail-ai-fail", item.ai?.FAIL);

    setText(
        "detail-ai-rate",
        formatRate(item.ai_pass_rate)
    );

    if (item.integrity !== "PASS") {

        setText(
            "detail-message",
            item.message ||
            "Snapshot chưa được kiểm chứng đầy đủ."
        );

    } else if (item.ai_overall_status !== "PASS") {

        setText(
            "detail-message",
            "Snapshot hợp lệ. Tuy nhiên, nội dung AI cần được xem xét trước khi áp dụng."
        );

    } else {

        setText(
            "detail-message",
            "Snapshot đã được kiểm chứng. Kết quả chỉ phản ánh dữ liệu tại thời điểm thu thập."
        );
    }

    const detail = document.getElementById("history-detail");

    detail.hidden = false;

    detail.scrollIntoView({
        behavior: "smooth",
        block: "start"
    });
}

document.addEventListener("DOMContentLoaded", () => {

    document.getElementById(
        "history-search"
    ).addEventListener("input", renderHistory);

    document.getElementById(
        "history-filter"
    ).addEventListener("change", renderHistory);

    loadHistory();
});
