
/**
 * Quản lý trang AI chẩn đoán bảo mật (/diagnosis).
 * Tải kết quả phân tích AI từ /api/findings, lọc và sắp xếp theo trạng thái
 * kiểm chứng AI (FAIL -> REVIEW -> PASS) và điểm rủi ro, đồng thời hiển thị chi tiết.
 */

let diagnosisData = null;

// Ánh xạ trạng thái kiểm chứng AI sang nhãn, màu sắc và thứ tự ưu tiên hiển thị
const aiLabels = {
    PASS: "Đạt kiểm chứng",
    REVIEW: "Cần xem xét",
    FAIL: "Không đạt"
};

const aiColors = {
    PASS: "#16a34a",
    REVIEW: "#ca8a04",
    FAIL: "#dc2626"
};

const aiPriority = {
    FAIL: 0,
    REVIEW: 1,
    PASS: 2
};


/**
 * Gán nội dung văn bản cho phần tử DOM theo ID.
 * @param {string} id - ID phần tử DOM.
 * @param {*} value - Giá trị hiển thị (mặc định "--" nếu null/undefined).
 */
function setText(id, value) {

    document.getElementById(id).textContent =
        value ?? "--";
}


/**
 * Chuyển đổi tên dịch vụ "ALL" sang nhãn tiếng Việt dễ đọc.
 * @param {string} service - Tên dịch vụ AWS hoặc "ALL".
 * @returns {string} Tên hiển thị.
 */
function displayService(service) {

    return service === "ALL"
        ? "Tất cả dịch vụ"
        : service;
}


/**
 * Mô tả rule AWS mà phát hiện này đánh giá (lấy nguyên dữ liệu Audit Engine, không qua AI).
 */
function directionLabel(direction) {

    return direction === "inbound"
        ? "Inbound (đi vào)"
        : direction === "outbound"
            ? "Outbound (đi ra)"
            : direction;
}

function protocolLabel(protocol) {

    const value = String(protocol ?? "");

    if (value === "-1") {
        return "Tất cả giao thức (-1)";
    }

    return value ? value.toUpperCase() : null;
}

function portLabel(f) {

    if (f.port !== null && f.port !== undefined) {
        return String(f.port);
    }

    return String(f.protocol) === "-1"
        ? "Tất cả cổng"
        : null;
}

function cidrLabel(f) {

    return f.direction === "outbound"
        ? "CIDR đích"
        : "CIDR nguồn";
}

function ruleSummary(f) {

    return [
        f.direction === "inbound" ? "Vào" : "Ra",
        protocolLabel(f.protocol),
        portLabel(f),
        (f.sources || []).join(", ")
    ].filter(Boolean).join(", ");
}

const SEVERITY_LABELS = {
    CRITICAL: "Nghiêm trọng",
    HIGH: "Cao",
    MEDIUM: "Trung bình",
    LOW: "Thấp",
    REVIEW: "Cần xem xét",
    INFO: "Thông tin"
};

function severityText(code) {

    return SEVERITY_LABELS[code]
        ? `${SEVERITY_LABELS[code]} (${code})`
        : code;
}

function ruleNote(f) {

    const allTraffic = String(f.protocol) === "-1";
    const publicCidr = (f.sources || []).some(s => s === "0.0.0.0/0" || s === "::/0");

    if (f.direction === "outbound" && allTraffic && publicCidr) {
        return "Lưu ý: đây là rule đi ra (outbound), không phải rule đi vào. "
            + "AWS tự thêm rule \"cho phép mọi lưu lượng ra 0.0.0.0/0\" khi tạo Security Group mới, "
            + "nên phát hiện này thường đến từ rule mặc định đó. Các rule đi vào dùng dải IP nội bộ "
            + "(vd. 10.x.x.x) không vi phạm bộ luật nên không có phát hiện riêng.";
    }

    return null;
}


/**
 * Kiểm tra dữ liệu hiện tại có sử dụng Audit Engine 3.0 hay không.
 * @returns {boolean} True nếu là Engine 3.0.
 */
function isEngineV3() {

    return diagnosisData.audit_engine_version === "3.0";
}


/**
 * Xác định phiên bản AI Ground Truth tương ứng với AI Validator.
 * @returns {string} "3.0" hoặc "2.0".
 */
function getAIGroundTruthVersion() {

    return String(diagnosisData.ai_validator_version).startsWith("3.")
        ? "3.0"
        : "2.0";
}


/**
 * Lấy điểm rủi ro hiệu lực tùy theo phiên bản Engine (3.0 dùng calculated_risk_score).
 * @param {Object} finding - Đối tượng phát hiện bảo mật.
 * @returns {number} Điểm rủi ro.
 */
function getRiskScore(finding) {

    return isEngineV3()
        ? finding.calculated_risk_score
        : finding.risk_score;
}


/**
 * Ẩn hoặc hiện một phần tử DOM theo ID bằng thuộc tính hidden.
 * @param {string} id - ID phần tử DOM.
 * @param {boolean} hidden - True để ẩn, false để hiện.
 */
function setHidden(id, hidden) {

    document.getElementById(id).hidden = hidden;
}


/**
 * Hiển thị khối thông tin tổng quan, phiên bản và các thẻ thống kê AI.
 */
function renderSummary() {

    const engineVersion =
        diagnosisData.audit_engine_version;

    const validatorVersion =
        diagnosisData.ai_validator_version;

    const v3 = isEngineV3();

    setText("audit-engine-version", engineVersion);

    setText("ai-validator-version", validatorVersion);

    setText("audit-ground-truth-version", engineVersion);

    setText(
        "ai-ground-truth-version",
        getAIGroundTruthVersion()
    );

    setHidden("context-review-card", !v3);

    setHidden("risk-model-note", !v3);

    setHidden("context-review-note", !v3);

    if (v3) {

        const contextCount =
            diagnosisData.findings.filter(
                f => f.requires_context_review === true
            ).length;

        setText(
            "context-review-count",
            contextCount
        );

        setText(
            "risk-model-note",
            "M\u00f4 h\u00ecnh \u0111i\u1ec3m r\u1ee7i ro 3.0 mang t\u00ednh s\u01a1 b\u1ed9 (PROVISIONAL), kh\u00f4ng ph\u1ea3i CVSS ho\u1eb7c x\u00e1c su\u1ea5t t\u1ea5n c\u00f4ng."
        );

        setText(
            "context-review-note",
            "\"C\u1ea7n xem x\u00e9t\": b\u00e0i vi\u1ebft c\u1ee7a AI ch\u01b0a ch\u1eafc \u0111\u00fang. \"C\u1ea7n x\u00e9t ng\u1eef c\u1ea3nh\": c\u1ea7n \u0111\u00e1nh gi\u00e1 ng\u1eef c\u1ea3nh v\u1eadn h\u00e0nh AWS."
        );

    } else {

        setText("context-review-count", "--");
    }

    setText("ai-model", diagnosisData.model);

    setText("run-id", diagnosisData.run_id);

    setText("integrity", diagnosisData.integrity);

    setText(
        "total-analyses",
        diagnosisData.total_findings
    );

    setText("ai-pass", diagnosisData.ai_pass);

    setText("ai-review", diagnosisData.ai_review);

    setText("ai-fail", diagnosisData.ai_fail);

    setText(
        "ai-rate",
        Number(diagnosisData.ai_pass_rate)
            .toFixed(2) + "%"
    );
}


/**
 * Lọc danh sách chẩn đoán AI theo từ khóa và trạng thái kiểm chứng,
 * sắp xếp ưu tiên FAIL -> REVIEW -> PASS rồi theo điểm rủi ro giảm dần, và render bảng.
 */
function renderDiagnosis() {

    const search = document.getElementById(
        "diagnosis-search"
    ).value.trim().toLowerCase();

    const status = document.getElementById(
        "ai-filter"
    ).value;

    const table = document.getElementById(
        "diagnosis-table"
    );

    table.replaceChildren();

    document.getElementById(
        "diagnosis-detail"
    ).hidden = true;

    const filtered = diagnosisData.findings.filter(f => {

        const text = [
            f.group_name,
            f.group_id,
            f.service,
            f.rule_id,
            f.finding_id,
            f.port
        ].join(" ").toLowerCase();

        return text.includes(search)
            && (!status || f.ai.status === status);
    });

    filtered.sort((a, b) => {

        const priority =
            aiPriority[a.ai.status]
            - aiPriority[b.ai.status];

        return priority || getRiskScore(b) - getRiskScore(a);
    });

    setText(
        "display-count",
        `Hiển thị ${filtered.length}/${diagnosisData.total_findings} kết quả phân tích`
    );

    if (!filtered.length) {

        const row = document.createElement("tr");

        const cell = document.createElement("td");

        cell.colSpan = 7;

        cell.textContent =
            "Không tìm thấy kết quả phù hợp.";

        row.appendChild(cell);

        table.appendChild(row);

        return;
    }

    filtered.forEach(f => {

        const row = document.createElement("tr");

        const values = [

            f.rule_id,

            f.group_name,

            ruleSummary(f),

            displayService(f.service),

            getRiskScore(f) + "/100",

            aiLabels[f.ai.status] || f.ai.status

        ];

        values.forEach(value => {

            const cell = document.createElement("td");

            cell.textContent = value ?? "--";

            row.appendChild(cell);
        });

        row.cells[5].style.color =
            aiColors[f.ai.status];

        row.cells[5].style.fontWeight = "bold";

        const cell = document.createElement("td");

        const button = document.createElement("button");

        button.className = "detail-button";

        button.textContent = "Xem chi tiết";

        button.addEventListener("click", () => {

            showDiagnosis(f);
        });

        cell.appendChild(button);

        row.appendChild(cell);

        table.appendChild(row);
    });
}


/**
 * Hiển thị khung chi tiết phân tích AI (nguyên nhân, nguy cơ, khuyến nghị, lý do kiểm chứng)
 * cho phát hiện được chọn và cuộn xuống vùng chi tiết.
 * @param {Object} f - Đối tượng phát hiện bảo mật kèm dữ liệu AI.
 */
function showDiagnosis(f) {

    setText(
        "detail-title",
        f.rule_id + " - " + f.group_name
    );

    setText("detail-id", f.finding_id);

    const findingLink = document.getElementById("open-finding");
    if (findingLink) findingLink.href = `/findings#${encodeURIComponent(f.finding_id)}`;

    setText("detail-group", f.group_id);

    setText("detail-vpc", f.vpc_id);

    setText("detail-direction", directionLabel(f.direction));

    setText("detail-protocol", protocolLabel(f.protocol));

    setText("detail-port", portLabel(f));

    setText("detail-cidr-label", cidrLabel(f));

    setText("detail-cidr", (f.sources || []).join(", ") || null);

    setText(
        "detail-service",
        displayService(f.service)
    );

    setText("detail-rule-severity", severityText(f.severity));

    const note = ruleNote(f);

    setText("detail-rule-note", note);

    setHidden("detail-rule-note", !note);

    setText(
        "detail-score",
        getRiskScore(f) + "/100"
    );

    const v3 = isEngineV3();

    setText(
        "detail-validator-version",
        diagnosisData.ai_validator_version
    );

    setText(
        "detail-ground-truth-version",
        getAIGroundTruthVersion()
    );

    [
        "detail-severity-row",
        "detail-context-row",
        "detail-risk-model-row",
        "detail-assessment-row"
    ].forEach(id => setHidden(id, !v3));

    if (v3) {

        const assessment =
            f.audit_details?.RiskAssessment;

        const classification =
            f.audit_details?.RiskClassification;

        setText(
            "detail-severity",
            severityText(f.calculated_severity)
        );

        setText(
            "detail-context-review",
            f.requires_context_review
                ? "C\u1ea7n \u0111\u00e1nh gi\u00e1"
                : "Kh\u00f4ng y\u00eau c\u1ea7u"
        );

        setText(
            "detail-risk-model",
            assessment?.model_version
        );

        setText(
            "detail-assessment-status",
            [
                assessment?.status,
                classification?.assessment_status
            ].filter(Boolean).join(" / ")
        );

    } else {

        [
            "detail-severity",
            "detail-context-review",
            "detail-risk-model",
            "detail-assessment-status"
        ].forEach(id => setText(id, "--"));
    }

    setText("detail-issue", f.issue);

    setText("detail-cause", f.ai.cause);

    setText("detail-risk", f.ai.risk);

    setText(
        "detail-recommendation",
        f.ai.recommendation
    );

    setText(
        "detail-ai-status",
        aiLabels[f.ai.status] || f.ai.status
    );

    document.getElementById(
        "detail-ai-status"
    ).style.color = aiColors[f.ai.status];

    const reasons = document.getElementById(
        "detail-reasons"
    );

    reasons.replaceChildren();

    const items = f.ai.reasons || [];

    if (items.length === 0 && f.ai.status === "PASS") {

        const li = document.createElement("li");

        li.textContent =
            "Bài viết của AI khớp với dữ liệu kiểm toán.";

        reasons.appendChild(li);

    } else if (items.length === 0) {

        const li = document.createElement("li");

        li.textContent =
            "Không có lý do chi tiết trong dữ liệu.";

        reasons.appendChild(li);

    } else {

        items.forEach(reason => {

            const li = document.createElement("li");

            li.textContent =
                typeof reason === "string"
                    ? reason
                    : JSON.stringify(reason);

            reasons.appendChild(li);
        });
    }

    const panel = document.getElementById(
        "diagnosis-detail"
    );

    panel.hidden = false;

    panel.scrollIntoView({
        behavior: "smooth",
        block: "start"
    });
}


/**
 * Tải dữ liệu phát hiện và chẩn đoán AI từ /api/findings,
 * khởi tạo giao diện tổng quan, bảng và gắn sự kiện lọc tìm kiếm.
 */
async function loadDiagnosis() {

    try {

        const response = await fetch("/api/findings", {
            cache: "no-store"
        });

        const result = await response.json();

        if (!response.ok || result.status !== "SUCCESS") {

            throw new Error(
                result.message || "Không thể tải dữ liệu AI."
            );
        }

        diagnosisData = result.data;

        renderSummary();

        renderDiagnosis();

        document.getElementById(
            "diagnosis-search"
        ).addEventListener("input", renderDiagnosis);

        document.getElementById(
            "ai-filter"
        ).addEventListener("change", renderDiagnosis);

        setText(
            "diagnosis-status",
            "Đã tải kết quả chẩn đoán AI"
        );

    } catch (error) {

        setText(
            "diagnosis-status",
            "Lỗi tải dữ liệu AI"
        );

        setText(
            "diagnosis-error",
            error.message
        );

        document.getElementById(
            "diagnosis-status"
        ).style.color = "#dc2626";
    }
}


document.addEventListener(
    "DOMContentLoaded",
    loadDiagnosis
);
