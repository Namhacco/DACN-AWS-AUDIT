
/**
 * DACN - Baseline Management UI 1.0
 *
 * Read-only Baseline inventory.
 * Verified version and approval evidence.
 * No automatic remediation.
 */

"use strict";

(() => {

    let baselines = [];
    let loading = false;
    let detailRequestId = 0;

    function element(id) {
        return document.getElementById(id);
    }

    function setText(id, value) {
        element(id).textContent = value ?? "--";
    }

    function formatVersion(value) {
        return value == null ? "--" : `V${value}`;
    }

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

    function statusColor(status) {

        const colors = {
            PASS: "#16a34a",
            APPROVED: "#16a34a",
            DRAFT: "#ca8a04",
            ARCHIVED: "#64748b",
            ERROR: "#dc2626",
            FAIL: "#dc2626"
        };

        return colors[status] || "#64748b";
    }

    function setStatus(message, error = false) {

        setText("baseline-status", message);

        element("baseline-status").style.color =
            error ? "#dc2626" : "#15803d";
    }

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

    function addButton(row, label, callback) {

        const cell = document.createElement("td");
        const button = document.createElement("button");

        button.type = "button";
        button.className = "detail-button";
        button.textContent = label;

        button.addEventListener("click", callback);

        cell.appendChild(button);
        row.appendChild(cell);
    }

    function emptyTable(id, columns, message) {

        const table = element(id);
        const row = document.createElement("tr");
        const cell = document.createElement("td");

        cell.colSpan = columns;
        cell.textContent = message;
        cell.style.textAlign = "center";

        row.appendChild(cell);
        table.replaceChildren(row);
    }

    async function getData(url) {

        const response = await fetch(url, {
            method: "GET",
            cache: "no-store",
            credentials: "same-origin",
            headers: {
                Accept: "application/json"
            }
        });

        if (
            response.status === 401 ||
            response.redirected
        ) {
            throw new Error(
                "Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại."
            );
        }

        if (response.status === 403) {
            throw new Error(
                "Bạn không có quyền truy cập Baseline."
            );
        }

        const contentType =
            response.headers.get("content-type") || "";

        if (!contentType.includes("application/json")) {
            throw new Error(
                "Máy chủ không trả về dữ liệu JSON hợp lệ."
            );
        }

        const result = await response.json();

        if (
            !response.ok ||
            result.status !== "SUCCESS" ||
            !result.data
        ) {
            throw new Error(
                result.message || "Không thể tải Baseline."
            );
        }

        return result.data;
    }

    function resetInventory() {

        baselines = [];

        [
            "api-version",
            "repository-integrity",
            "total-baselines",
            "total-versions",
            "approved-count",
            "drift-ready-count"
        ].forEach(id => setText(id, "--"));

        setText("display-count", "");

        element("baseline-detail").hidden = true;

        element("baseline-table").replaceChildren();
        element("version-table").replaceChildren();
        element("rule-table").replaceChildren();
    }

    function renderInventory() {

        const search = element("baseline-search")
            .value.trim().toLowerCase();

        const filter = element("baseline-filter").value;

        const filtered = baselines.filter(item => {

            const searchable = [
                item.baseline_id,
                item.baseline_name,
                item.resource_id,
                item.resource_name,
                item.region
            ].join(" ").toLowerCase();

            return searchable.includes(search) &&
                (!filter || item.latest_status === filter);
        });

        const table = element("baseline-table");

        table.replaceChildren();

        setText(
            "display-count",
            `Hiển thị ${filtered.length}/${baselines.length} Baseline`
        );

        if (filtered.length === 0) {

            emptyTable(
                "baseline-table",
                9,
                "Không có Baseline phù hợp."
            );

            return;
        }

        filtered.forEach(item => {

            const row = document.createElement("tr");

            addCell(row, item.baseline_name);
            addCell(row, item.resource_id);
            addCell(row, item.region);

            addCell(
                row,
                formatVersion(item.latest_version)
            );

            addCell(
                row,
                item.latest_status,
                statusColor(item.latest_status)
            );

            addCell(
                row,
                formatVersion(item.latest_approved_version)
            );

            addCell(
                row,
                item.integrity,
                statusColor(item.integrity)
            );

            addCell(
                row,
                item.drift_detection_available
                    ? "READY"
                    : "NOT READY",
                item.drift_detection_available
                    ? "#16a34a"
                    : "#ca8a04"
            );

            addButton(
                row,
                "Xem chi tiết",
                () => loadDetail(item.baseline_id)
            );

            table.appendChild(row);
        });
    }

    async function loadInventory() {

        if (loading) {
            return;
        }

        loading = true;
        detailRequestId++;

        element("refresh-baselines").disabled = true;

        setStatus("Đang kiểm chứng Baseline...");
        setText("baseline-error", "");

        resetInventory();

        try {

            const data = await getData("/api/baselines");

            if (
                !Array.isArray(data.baselines) ||
                data.repository_integrity !== "PASS" ||
                data.auto_remediation !== false ||
                data.baselines.some(item =>
                    item.integrity !== "PASS" ||
                    item.auto_remediation !== false
                )
            ) {
                throw new Error(
                    "Dữ liệu Repository không đạt yêu cầu."
                );
            }

            baselines = data.baselines;

            setText(
                "api-version",
                data.web_baseline_version
            );

            setText(
                "repository-integrity",
                data.repository_integrity
            );

            setText(
                "total-baselines",
                data.total_baselines
            );

            setText(
                "total-versions",
                data.total_versions
            );

            setText(
                "approved-count",
                data.approved_count
            );

            setText(
                "drift-ready-count",
                data.drift_ready_count
            );

            renderInventory();

            setStatus("Đã kiểm chứng Baseline");

        } catch (error) {

            resetInventory();

            emptyTable(
                "baseline-table",
                9,
                "Không thể tải dữ liệu Baseline."
            );

            setStatus("Lỗi tải dữ liệu", true);

            setText("baseline-error", error.message);

            console.error(error);

        } finally {

            loading = false;

            element("refresh-baselines").disabled = false;
        }
    }

    async function loadDetail(baselineId) {

        const requestId = ++detailRequestId;

        element("baseline-detail").hidden = true;

        setText("baseline-error", "");

        setStatus("Đang kiểm chứng chi tiết...");

        try {

            const data = await getData(
                `/api/baselines/${encodeURIComponent(baselineId)}`
            );

            if (requestId !== detailRequestId) {
                return;
            }

            if (
                data.baseline_id !== baselineId ||
                data.integrity !== "PASS" ||
                data.auto_remediation !== false ||
                !Array.isArray(data.versions) ||
                data.versions.length === 0 ||
                data.versions.some(version =>
                    version.integrity !== "PASS" ||
                    version.auto_remediation !== false ||
                    !Array.isArray(version.rules)
                )
            ) {
                throw new Error(
                    "Chi tiết Baseline không hợp lệ."
                );
            }

            setText("detail-id", data.baseline_id);
            setText("detail-name", data.baseline_name);
            setText("detail-resource", data.resource_id);
            setText("detail-region", data.region);

            setText(
                "detail-latest",
                formatVersion(data.latest_version)
            );

            setText(
                "detail-approved",
                formatVersion(data.latest_approved_version)
            );

            setText("detail-status", data.latest_status);
            setText("detail-integrity", data.integrity);

            renderVersions(data.versions);

            const latest = data.versions.find(
                version =>
                    version.version === data.latest_version
            );

            if (!latest) {
                throw new Error(
                    "Không tìm thấy phiên bản mới nhất."
                );
            }

            showVersion(latest);

            element("baseline-detail").hidden = false;

            element("baseline-detail").scrollIntoView({
                behavior: "smooth",
                block: "start"
            });

            setStatus("Đã kiểm chứng chi tiết");

        } catch (error) {

            if (requestId !== detailRequestId) {
                return;
            }

            element("baseline-detail").hidden = true;

            setStatus("Lỗi kiểm chứng chi tiết", true);

            setText("baseline-error", error.message);

            console.error(error);
        }
    }

    function renderVersions(versions) {

        const table = element("version-table");

        table.replaceChildren();

        versions.forEach(version => {

            const row = document.createElement("tr");

            addCell(row, formatVersion(version.version));
            addCell(row, version.stored_status);

            addCell(
                row,
                version.status,
                statusColor(version.status)
            );

            addCell(row, version.rule_count);
            addCell(row, version.created_by);
            addCell(row, formatDate(version.created_at));

            addCell(
                row,
                version.approval_verified
                    ? "VERIFIED"
                    : "PENDING",
                version.approval_verified
                    ? "#16a34a"
                    : "#ca8a04"
            );

            addCell(
                row,
                version.integrity,
                statusColor(version.integrity)
            );

            addButton(
                row,
                "Xem cấu hình",
                () => showVersion(version)
            );

            table.appendChild(row);
        });
    }

    function showVersion(version) {

        setText(
            "version-number",
            formatVersion(version.version)
        );

        setText("version-account", version.account_id);
        setText("version-vpc", version.vpc_id);
        setText("version-status", version.status);
        setText("version-approver", version.approved_by);

        setText(
            "version-approved-at",
            formatDate(version.approved_at)
        );

        setText(
            "version-approval-id",
            version.approval_id
        );

        setText(
            "version-content-hash",
            version.content_sha256
        );

        setText(
            "version-approved-hash",
            version.approved_sha256
        );

        setText(
            "version-evidence-hash",
            version.evidence_sha256
        );

        renderRules(version.rules);

        if (
            version.status === "APPROVED" &&
            version.approval_verified === true
        ) {

            setText(
                "detail-message",
                "Phiên bản có bằng chứng phê duyệt hợp lệ tại thời điểm kiểm chứng. Hệ thống sử dụng phiên bản đã phê duyệt mới nhất làm tham chiếu Drift."
            );

        } else {

            setText(
                "detail-message",
                "Phiên bản đang xem chưa đủ điều kiện làm tham chiếu Drift. Cần có bằng chứng phê duyệt ADMIN hợp lệ."
            );
        }
    }

    function renderRules(rules) {

        const table = element("rule-table");

        table.replaceChildren();

        if (rules.length === 0) {

            emptyTable(
                "rule-table",
                7,
                "Phiên bản không chứa quy tắc bảo mật."
            );

            return;
        }

        rules.forEach(rule => {

            const row = document.createElement("tr");

            addCell(row, rule.direction);
            addCell(row, rule.protocol);
            addCell(row, rule.from_port);
            addCell(row, rule.to_port);
            addCell(row, rule.target_type);
            addCell(row, rule.target_value);
            addCell(row, rule.description);

            table.appendChild(row);
        });
    }

    document.addEventListener("DOMContentLoaded", () => {

        element("refresh-baselines")
            .addEventListener("click", loadInventory);

        element("baseline-search")
            .addEventListener("input", renderInventory);

        element("baseline-filter")
            .addEventListener("change", renderInventory);

        loadInventory();
    });

})();
