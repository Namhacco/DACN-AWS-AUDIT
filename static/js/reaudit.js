
/**
 * Quản lý trang Tái kiểm toán & So sánh snapshot (/reaudit).
 * Tải danh sách snapshot hợp lệ, ghép cặp phiên trước/sau tương thích phiên bản,
 * gửi yêu cầu so sánh (/api/reaudit/compare), hiển thị biến động và tải báo cáo PDF (/api/reaudit/pdf).
 */

// Hàm rút gọn truy vấn phần tử DOM theo ID
const $ = id => document.getElementById(id);

let comparisonData = null;
let snapshots = [];
let comparing = false;

const severityLabels = {
    CRITICAL: "Nghiêm trọng",
    HIGH: "Cao",
    MEDIUM: "Trung b\u00ecnh",
    LOW: "Th\u1ea5p",
    REVIEW: "Cần xem xét",
    INFO: "Thông tin"
};

const changeLabels = {
    disappeared: "Đã biến mất",
    persistent: "Còn tồn tại",
    new_issues: "Mới xuất hiện"
};

/**
 * Gán nội dung văn bản cho phần tử DOM theo ID.
 * @param {string} id - ID phần tử DOM.
 * @param {*} value - Giá trị hiển thị (mặc định "--").
 */
function setText(id, value) {
    $(id).textContent = value ?? "--";
}

/**
 * Gửi yêu cầu HTTP và trả về dữ liệu JSON chuẩn hóa từ API.
 * Chấp nhận cả định dạng phản hồi đặc thù của /api/history (SQL_SERVER).
 * @param {string} url - Đường dẫn API.
 * @param {RequestInit} options - Tùy chọn fetch.
 * @returns {Promise<Object>} Dữ liệu trả về.
 */
async function requestJSON(url, options = {}) {

    const response = await fetch(url, options);
    const result = await response.json();

    if (!response.ok) {
        throw new Error(
            result.message || "Yêu cầu không thành công."
        );
    }

    if (result.status === "SUCCESS") {
        return result.data;
    }

    if (
        url === "/api/history" &&
        result.source === "SQL_SERVER" &&
        Array.isArray(result.snapshots)
    ) {
        return result;
    }

    throw new Error(
        result.message || "Dữ liệu API không hợp lệ."
    );
}
/**
 * Tạo khóa định danh tổ hợp phiên bản (Engine/Validator) nếu thuộc danh sách hỗ trợ.
 * @param {Object} snapshot - Dữ liệu snapshot.
 * @returns {string|null} Khóa phiên bản hoặc null nếu không hợp lệ.
 */
function getVersionKey(snapshot) {

    if (!snapshot) return null;

    const key =
        snapshot.audit_engine_version + "/" +
        snapshot.ai_validator_version;

    return [
        "2.0/2.1",
        "3.0/2.1",
        "3.0/3.0",
        "3.0/3.1"
    ].includes(key) ? key : null;
}


/**
 * Kiểm tra hai snapshot có cùng tổ hợp phiên bản Engine/Validator hợp lệ hay không.
 * @param {Object} oldSnapshot - Snapshot trước.
 * @param {Object} newSnapshot - Snapshot sau.
 * @returns {boolean}
 */
function sameVersions(oldSnapshot, newSnapshot) {

    const oldKey = getVersionKey(oldSnapshot);
    const newKey = getVersionKey(newSnapshot);

    return oldKey !== null && oldKey === newKey;
}


/**
 * Tạo nhãn hiển thị cho mỗi option trong dropdown chọn snapshot.
 * @param {Object} snapshot - Dữ liệu snapshot.
 * @returns {string}
 */
function snapshotLabel(snapshot) {

    return snapshot.run_id +
        " | Engine " +
        (snapshot.audit_engine_version ?? "--") +
        " | Validator " +
        (snapshot.ai_validator_version ?? "--") +
        " | " +
        snapshot.total_findings +
        " findings";
}


/**
 * Xác thực cặp snapshot đang chọn: khác Run ID, cùng phiên bản và phiên trước thu thập sớm hơn phiên sau.
 * @returns {boolean}
 */
function validSelection() {

    const oldSnapshot = snapshots.find(
        item => item.run_id === $("old-run").value
    );

    const newSnapshot = snapshots.find(
        item => item.run_id === $("new-run").value
    );

    return Boolean(
        oldSnapshot &&
        newSnapshot &&
        oldSnapshot.run_id !== newSnapshot.run_id &&
        sameVersions(oldSnapshot, newSnapshot) &&
        Date.parse(oldSnapshot.collected_at) <
        Date.parse(newSnapshot.collected_at)
    );
}


/**
 * Cập nhật trạng thái bật/tắt nút "Thực hiện so sánh" và thông báo tương thích phiên bản.
 */
function updateCompareButton() {

    const valid = validSelection();

    $("compare-button").disabled =
        comparing || !valid;

    const oldRun = $("old-run").value;
    const newRun = $("new-run").value;

    if (!oldRun || !newRun) {

        setText(
            "version-message",
            "Ch\u1ecdn hai Snapshot c\u00f9ng phi\u00ean b\u1ea3n."
        );

    } else {

        setText(
            "version-message",
            valid
                ? "Phi\u00ean b\u1ea3n v\u00e0 th\u1eddi gian: ph\u00f9 h\u1ee3p. Backend s\u1ebd ki\u1ec3m ch\u1ee9ng \u0111\u1ea7y \u0111\u1ee7."
                : "Hai Snapshot kh\u00f4ng t\u01b0\u01a1ng th\u00edch phi\u00ean b\u1ea3n ho\u1eb7c th\u1eddi gian."
        );
    }

    $("version-message").style.color =
        valid ? "#16a34a" : "#ca8a04";
}

/**
 * Đổ danh sách snapshot vào hai thẻ select (#old-run, #new-run) và giữ nguyên lựa chọn hiện tại.
 */
function updateSnapshotOptions() {

    const oldSelect = $("old-run");
    const newSelect = $("new-run");

    const oldValue = oldSelect.value;
    const newValue = newSelect.value;

    oldSelect.replaceChildren(
        new Option("Ch\u1ecdn phi\u00ean tr\u01b0\u1edbc", "")
    );

    newSelect.replaceChildren(
        new Option("Ch\u1ecdn phi\u00ean sau", "")
    );

    for (const snapshot of snapshots) {

        const label = snapshotLabel(snapshot);

        oldSelect.add(
            new Option(label, snapshot.run_id)
        );

        newSelect.add(
            new Option(label, snapshot.run_id)
        );
    }

    oldSelect.value = oldValue;
    newSelect.value = newValue;

    updateCompareButton();
}

/**
 * Tải lịch sử snapshot từ /api/history, lọc các snapshot đạt PASS và tương thích,
 * đồng thời tự động chọn sẵn cặp snapshot mới nhất có thể so sánh.
 */
async function loadSnapshots() {

    try {

        const data = await requestJSON("/api/history");

        snapshots = data.snapshots
            .filter(item =>
                item.selectable === true &&
                item.integrity === "PASS" &&
                getVersionKey(item) !== null &&
                Number.isFinite(
                    Date.parse(item.collected_at)
                )
            )
            .sort((a, b) =>
                a.run_id.localeCompare(b.run_id)
            );


        updateSnapshotOptions();

        const ordered = [...snapshots].sort(
            (a, b) =>
                Date.parse(b.collected_at) -
                Date.parse(a.collected_at)
        );

        let pair = null;

        for (const newer of ordered) {

            const older = ordered.find(item =>
                sameVersions(item, newer) &&
                Date.parse(item.collected_at) <
                Date.parse(newer.collected_at)
            );

            if (older) {
                pair = [older, newer];
                break;
            }
        }

        if (pair) {

            $("old-run").value = pair[0].run_id;
            $("new-run").value = pair[1].run_id;

            setText(
                "reaudit-status",
                "\u0110\u00e3 t\u1ea3i l\u1ecbch s\u1eed ki\u1ec3m to\u00e1n"
            );

        } else {

            setText(
                "compare-message",
                "Ch\u01b0a c\u00f3 c\u1eb7p Snapshot c\u00f9ng phi\u00ean b\u1ea3n v\u00e0 kh\u00e1c th\u1eddi gian."
            );

            setText(
                "reaudit-status",
                "Ch\u01b0a \u0111\u1ee7 d\u1eef li\u1ec7u"
            );
        }

        updateCompareButton();

    } catch (error) {

        setText("compare-message", error.message);
        setText("reaudit-status", "Lỗi tải dữ liệu");
    }
}

/**
 * Thêm một hàng dữ liệu mới vào bảng theo ID của tbody.
 * @param {string} tableId - ID phần tử tbody.
 * @param {Array<*>} values - Danh sách giá trị các cột.
 * @returns {HTMLTableRowElement}
 */
function appendRow(tableId, values) {

    const row = document.createElement("tr");

    for (const value of values) {

        const cell = document.createElement("td");

        cell.textContent = value ?? "--";

        row.appendChild(cell);
    }

    $(tableId).appendChild(row);

    return row;
}

/**
 * Render bảng so sánh số lượng phát hiện theo từng mức độ rủi ro (trước, sau, chênh lệch).
 * @param {Object} data - Kết quả so sánh từ backend.
 */
function renderSeverity(data) {

    $("severity-table").replaceChildren();

    const isV3 =
        data.audit_engine_version === "3.0";

    const groups = isV3
        ? ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
        : ["CRITICAL", "HIGH", "REVIEW", "INFO"];

    const statistics = isV3
        ? data.calculated_severity_comparison
        : data.severity_comparison;

    if (!statistics) {
        throw new Error(
            "Missing severity comparison statistics"
        );
    }

    for (const severity of groups) {

        const item = statistics[severity];

        if (
            !item ||
            !Number.isInteger(item.old) ||
            !Number.isInteger(item.new)
        ) {
            throw new Error(
                "Invalid severity statistics: " + severity
            );
        }

        const difference = item.new - item.old;

        const row = appendRow("severity-table", [
            severityLabels[severity],
            item.old,
            item.new,
            difference > 0
                ? "+" + difference
                : difference
        ]);

        row.lastElementChild.style.color =
            difference < 0 ? "#16a34a" :
            difference > 0 ? "#dc2626" :
            "#64748b";
    }
}

/**
 * Lọc và render bảng chi tiết biến động từng phát hiện (biến mất, tồn tại, mới xuất hiện).
 */
function renderChanges() {

    if (!comparisonData) return;

    $("changes-table").replaceChildren();

    const filter = $("change-filter").value;

    const groups = [
        "disappeared",
        "persistent",
        "new_issues"
    ];

    let count = 0;

    for (const group of groups) {

        if (filter !== "all" && filter !== group) {
            continue;
        }

        for (const item of comparisonData[group]) {

            const isV3 =
                comparisonData.audit_engine_version === "3.0";

            const severity = isV3
                ? item.RiskClassification?.score_severity
                : item.Severity;

            const score = isV3
                ? item.RiskAssessment?.score
                : item.RiskScore;

            const row = appendRow("changes-table", [
                item.RuleId,
                item.GroupName || item.GroupId,
                item.Service === "ALL"
                    ? "Tất cả dịch vụ"
                    : item.Service,
                item.Port ?? "Không áp dụng",
                severityLabels[severity]
                    || severity,
                score,
                changeLabels[group]
            ]);

            row.lastElementChild.style.color =
                group === "disappeared" ? "#16a34a" :
                group === "new_issues" ? "#dc2626" :
                "#ca8a04";

            count++;
        }
    }

    if (count === 0) {

        const row = document.createElement("tr");
        const cell = document.createElement("td");

        cell.colSpan = 7;
        cell.textContent = "Không có phát hiện phù hợp.";

        row.appendChild(cell);

        $("changes-table").appendChild(row);
    }
}

/**
 * Render bảng thống kê thay đổi số lượng Context Review (chỉ áp dụng cho Engine 3.0).
 * @param {Object} data - Kết quả so sánh từ backend.
 */
function renderContextComparison(data) {

    const panel = $("context-comparison-panel");

    panel.hidden =
        data.audit_engine_version !== "3.0";

    if (panel.hidden) {

        setText("context-old", "--");
        setText("context-new", "--");
        setText("context-change", "--");
        setText("context-comparison-note", "");

        return;
    }

    const context = data.context_review_comparison;

    if (
        !context ||
        !Number.isInteger(context.old) ||
        !Number.isInteger(context.new) ||
        context.old < 0 ||
        context.new < 0 ||
        context.old > data.old_total ||
        context.new > data.new_total
    ) {
        throw new Error(
            "Invalid context review statistics"
        );
    }

    const difference = context.new - context.old;

    setText("context-old", context.old);

    setText("context-new", context.new);

    setText(
        "context-change",
        difference > 0
            ? "+" + difference
            : difference
    );

    $("context-change").style.color = "#64748b";

    setText(
        "context-comparison-note",
        "Context Review ph\u1ea3n \u00e1nh nhu c\u1ea7u "
        + "\u0111\u00e1nh gi\u00e1 ng\u1eef c\u1ea3nh "
        + "v\u1eadn h\u00e0nh AWS, kh\u00f4ng ph\u1ea3i "
        + "k\u1ebft qu\u1ea3 ki\u1ec3m ch\u1ee9ng AI. "
        + "S\u1ed1 l\u01b0\u1ee3ng gi\u1ea3m kh\u00f4ng "
        + "\u0111\u1ed3ng ngh\u0129a r\u1ee7i ro "
        + "\u0111\u00e3 \u0111\u01b0\u1ee3c kh\u1eafc ph\u1ee5c."
    );
}


/**
 * Hiển thị toàn bộ kết quả so sánh tái kiểm toán lên giao diện.
 * @param {Object} data - Kết quả trả về từ /api/reaudit/compare.
 */
function renderComparison(data) {

    const engine = data.audit_engine_version;
    const validator = data.ai_validator_version;

    if (!getVersionKey(data)) {
        throw new Error(
            "Unsupported comparison versions"
        );
    }

    comparisonData = data;

    setText("result-engine-version", engine);
    setText("result-validator-version", validator);
    setText("result-audit-gt", engine);

    setText(
        "result-ai-gt",
        String(validator).startsWith("3.") ? "3.0" : "2.0"
    );

    setText(
        "result-sql-consistency",
        data.database_consistency
    );

    setText("result-old-run", data.old_run);
    setText("result-new-run", data.new_run);

    setText(
        "result-integrity",
        data.integrity_check
    );

    setText(
        "result-comparability",
        data.comparability_check
    );

    setText("old-total", data.old_total);
    setText("new-total", data.new_total);

    setText(
        "disappeared-count",
        data.disappeared_count
    );

    setText(
        "persistent-count",
        data.persistent_count
    );

    setText("new-count", data.new_count);

    renderSeverity(data);
    renderContextComparison(data);
    renderChanges();

    $("comparison-limitations").replaceChildren();

    for (const message of data.limitations || []) {

        const li = document.createElement("li");

        li.textContent = message;

        $("comparison-limitations").appendChild(li);
    }

    $("comparison-result").hidden = false;
}

/**
 * Gửi yêu cầu POST /api/reaudit/compare cho cặp phiên đã chọn và hiển thị kết quả.
 */
async function compareSnapshots() {

    if (comparing || !validSelection()) return;

    comparing = true;

    updateCompareButton();

    $("old-run").disabled = true;
    $("new-run").disabled = true;

    $("comparison-result").hidden = true;

    comparisonData = null;

    setText("compare-message", "");

    setText(
        "reaudit-status",
        "Đang kiểm chứng và so sánh..."
    );

    try {

        const data = await requestJSON(
            "/api/reaudit/compare",
            {
                method: "POST",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify({
                    old_run_id: $("old-run").value,
                    new_run_id: $("new-run").value
                })
            }
        );

        if (
            data.integrity_check !== "PASS" ||
            data.comparability_check !== "PASS"
        ) {
            throw new Error(
                "Hai phiên chưa đủ điều kiện so sánh."
            );
        }

        renderComparison(data);

        setText(
            "reaudit-status",
            "So sánh hoàn thành"
        );

    } catch (error) {

        setText("compare-message", error.message);

        setText(
            "reaudit-status",
            "So sánh không thành công"
        );

    } finally {

        comparing = false;

        $("old-run").disabled = false;
        $("new-run").disabled = false;

        updateCompareButton();
    }
}

/**
 * Gửi yêu cầu POST /api/reaudit/pdf để tạo và tải xuống file PDF báo cáo tái kiểm toán.
 */
async function downloadReauditPDF() {

    if (!comparisonData || comparing) return;

    const button = $("download-reaudit-pdf");

    if (button.disabled) return;

    const oldRun = comparisonData.old_run;
    const newRun = comparisonData.new_run;

    button.disabled = true;
    button.textContent = "Đang tạo PDF...";
    button.style.opacity = "0.6";

    setText("compare-message", "");

    try {

        const response = await fetch(
            "/api/reaudit/pdf",
            {
                method: "POST",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify({
                    old_run_id: oldRun,
                    new_run_id: newRun
                })
            }
        );

        if (!response.ok) {

            const error = await response.json()
                .catch(() => ({}));

            throw new Error(
                error.message ||
                "Không thể tạo báo cáo PDF."
            );
        }

        const contentType =
            response.headers.get("Content-Type") || "";

        if (!contentType.includes("application/pdf")) {

            throw new Error(
                "Dữ liệu trả về không phải PDF."
            );
        }

        const blob = await response.blob();

        const url = URL.createObjectURL(blob);

        const link = document.createElement("a");

        link.href = url;

        link.download =
            `AWS_Reaudit_${oldRun}_to_${newRun}.pdf`;

        document.body.appendChild(link);

        link.click();

        link.remove();

        setTimeout(() => {
            URL.revokeObjectURL(url);
        }, 1000);

    } catch (error) {

        setText("compare-message", error.message);

    } finally {

        button.disabled = false;

        button.textContent = "Tải báo cáo PDF";

        button.style.opacity = "1";
    }
}

/**
 * Xóa kết quả so sánh cũ khi người dùng thay đổi lựa chọn phiên trước hoặc phiên sau.
 */
function selectionChanged() {

    comparisonData = null;

    $("comparison-result").hidden = true;

    setText("compare-message", "");

    updateSnapshotOptions();
}

document.addEventListener("DOMContentLoaded", () => {

    $("old-run").addEventListener(
        "change",
        selectionChanged
    );

    $("new-run").addEventListener(
        "change",
        selectionChanged
    );

    $("change-filter").addEventListener(
        "change",
        renderChanges
    );

        $("compare-button").addEventListener(
        "click",
        compareSnapshots
    );

    $("download-reaudit-pdf").addEventListener(
        "click",
        downloadReauditPDF
    );

    loadSnapshots();
});
