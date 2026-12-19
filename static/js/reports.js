/**
 * Quản lý trang Báo cáo kiểm toán (/reports).
 * Tải danh sách báo cáo HTML/PDF của các snapshot từ /api/reports,
 * lọc theo từ khóa/loại phiên và tạo liên kết xem trực tiếp hoặc tải xuống.
 */

let reports = [];

// Hàm rút gọn truy vấn phần tử DOM theo ID
const getElement = (id) => document.getElementById(id);

/**
 * Định dạng chuỗi thời gian ISO theo chuẩn tiếng Việt.
 * @param {string} value - Chuỗi ngày giờ.
 * @returns {string}
 */
function formatDate(value) {
    if (!value) return "--";

    return new Date(value).toLocaleString("vi-VN");
}

/**
 * Chuyển đổi dung lượng tệp từ byte sang KB (2 chữ số thập phân).
 * @param {number} bytes - Kích thước tệp tính bằng byte.
 * @returns {string}
 */
function formatSize(bytes) {
    return (bytes / 1024).toFixed(2) + " KB";
}

/**
 * Tạo và thêm một ô `<td>` chứa văn bản vào hàng bảng `<tr>`.
 * @param {HTMLTableRowElement} row - Hàng đích.
 * @param {*} value - Nội dung hiển thị.
 * @returns {HTMLTableCellElement}
 */
function addCell(row, value) {
    const cell = document.createElement("td");

    cell.textContent = value;

    row.appendChild(cell);

    return cell;
}

/**
 * Tạo nút liên kết `<a>` cho thao tác xem báo cáo, tải HTML hoặc tải PDF.
 * @param {string} text - Nhãn nút.
 * @param {string} url - Đường dẫn đích.
 * @param {string} color - Màu nền nút.
 * @param {boolean} newTab - Mở ở tab mới nếu true.
 * @returns {HTMLAnchorElement}
 */
function createAction(text, url, color, newTab = false) {
    const link = document.createElement("a");

    link.textContent = text;
    link.href = url;

    link.style.display = "inline-block";
    link.style.padding = "9px 12px";
    link.style.background = color;
    link.style.color = "#ffffff";
    link.style.borderRadius = "6px";
    link.style.textDecoration = "none";
    link.style.whiteSpace = "nowrap";

    if (newTab) {
        link.target = "_blank";
        link.rel = "noopener noreferrer";
    }

    return link;
}

/**
 * Suy ra các phiên bản Engine, Validator và Ground Truth của báo cáo
 * nếu báo cáo đạt kiểm tra toàn vẹn và thuộc tổ hợp phiên bản hỗ trợ.
 * @param {Object} report - Dữ liệu báo cáo.
 * @returns {{engine: string, validator: string, auditGroundTruth: string, aiGroundTruth: string}}
 */
function getReportVersions(report) {

    const unknown = {
        engine: "--",
        validator: "--",
        auditGroundTruth: "--",
        aiGroundTruth: "--"
    };

    if (report.integrity !== "PASS") {
        return unknown;
    }

    const engine = report.audit_engine_version;

    const validator = report.ai_validator_version;

    const supported =
        (engine === "2.0" && validator === "2.1") ||
        (engine === "3.0" && validator === "2.1") ||
        (engine === "3.0" && validator === "3.0") ||
        (engine === "3.0" && validator === "3.1");

    if (!supported) {
        return unknown;
    }

    return {
        engine,
        validator,
        auditGroundTruth: engine,
        aiGroundTruth:
            String(validator).startsWith("3.") ? "3.0" : "2.0"
    };
}


/**
 * Lọc danh sách báo cáo theo từ khóa tìm kiếm và trạng thái active/history,
 * sau đó render bảng báo cáo kèm các nút Xem / Tải HTML / Tải PDF.
 */
function renderReports() {

    const keyword = getElement("report-search")
        .value.trim().toLowerCase();

    const filter = getElement("report-filter").value;

    const filtered = reports.filter(report => {

        const versions = getReportVersions(report);

        const searchable = [
            report.run_id,
            report.region,
            versions.engine,
            versions.validator,
            versions.auditGroundTruth,
            versions.aiGroundTruth
        ].join(" ").toLowerCase();

        if (!searchable.includes(keyword)) {
            return false;
        }

        if (filter === "active" && !report.is_active) {
            return false;
        }

        if (filter === "history" && report.is_active) {
            return false;
        }

        return true;
    });

    const table = getElement("reports-table");

    table.replaceChildren();

    getElement("display-count").textContent =
        `Hiển thị ${filtered.length}/${reports.length} báo cáo`;

    if (filtered.length === 0) {

        const row = document.createElement("tr");

        const cell = addCell(
            row,
            "Không tìm thấy báo cáo phù hợp."
        );

        cell.colSpan = 13;
        cell.style.textAlign = "center";

        table.appendChild(row);

        return;
    }

    filtered.forEach(report => {

        const row = document.createElement("tr");

        const runCell = addCell(row, report.run_id);

        runCell.style.overflowWrap = "anywhere";

        if (report.is_active) {

            const active = document.createElement("div");

            active.textContent = "Đang sử dụng";
            active.style.color = "#16a34a";
            active.style.fontSize = "12px";
            active.style.marginTop = "6px";

            runCell.appendChild(active);
        }

        addCell(row, formatDate(report.saved_at));

        addCell(row, report.region);

        const versions = getReportVersions(report);

        addCell(row, versions.engine);

        addCell(row, versions.validator);

        addCell(row, versions.auditGroundTruth);

        addCell(row, versions.aiGroundTruth);

        addCell(row, report.total_findings);

        const critical = addCell(
            row,
            report.severity.CRITICAL
        );

        if (report.severity.CRITICAL > 0) {
            critical.style.color = "#dc2626";
            critical.style.fontWeight = "bold";
        }

        addCell(
            row,
            Number(report.ai_pass_rate).toFixed(2) + "%"
        );

        addCell(row, formatSize(report.file_size));

        const integrity = addCell(
            row,
            report.integrity
        );

        integrity.style.color = "#16a34a";
        integrity.style.fontWeight = "bold";

        const actions = document.createElement("td");

        const actionBox = document.createElement("div");

        actionBox.style.display = "flex";
        actionBox.style.gap = "8px";
        actionBox.style.flexWrap = "wrap";

        actionBox.appendChild(
            createAction(
                "Xem báo cáo",
                report.view_url,
                "#2563eb",
                true
            )
        );

        actionBox.appendChild(
            createAction(
                "Tải HTML",
                report.download_url,
                "#16a34a"
            )
        );

        actionBox.appendChild(
            createAction(
                "Tải PDF",
                "/reports/" +
                    encodeURIComponent(report.run_id) +
                    "/pdf",
                "#dc2626"
            )
        );

        actions.appendChild(actionBox);

        row.appendChild(actions);

        table.appendChild(row);
    });
}

/**
 * Gọi API /api/reports để tải danh sách báo cáo và cập nhật thẻ thống kê.
 */
async function loadReports() {

    const status = getElement("reports-status");
    const error = getElement("reports-error");

    try {

        const response = await fetch("/api/reports", {
            cache: "no-store"
        });

        const result = await response.json();

        if (!response.ok || result.status !== "SUCCESS") {

            throw new Error(
                result.message || "Không thể tải báo cáo."
            );
        }

        const data = result.data;

        reports = data.reports;

        getElement("active-run").textContent =
            data.active_run_id;

        getElement("total-reports").textContent =
            data.total_reports;

        getElement("verified-reports").textContent =
            reports.filter(
                report => report.integrity === "PASS"
            ).length;

        status.textContent = "Đã tải báo cáo AWS";
        status.style.color = "#15803d";

        error.textContent = "";

        renderReports();

    } catch (err) {

        reports = [];

        [
            "active-run",
            "total-reports",
            "verified-reports"
        ].forEach(id => {
            getElement(id).textContent = "--";
        });

        renderReports();

        status.textContent = "Lỗi tải báo cáo";
        status.style.color = "#dc2626";

        error.textContent = err.message;
    }
}

document.addEventListener("DOMContentLoaded", () => {

    getElement("report-search").addEventListener(
        "input",
        renderReports
    );

    getElement("report-filter").addEventListener(
        "change",
        renderReports
    );

    loadReports();
});