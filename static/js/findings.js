
/**
 * Quản lý trang Kiểm toán bảo mật (/findings).
 * Tải danh sách phát hiện sai lệch cấu hình Security Group từ /api/findings,
 * điều chỉnh giao diện theo Audit Engine (2.0 hoặc 3.0), lọc, sắp xếp và hiển thị chi tiết.
 */

let findingData = null;

// Ánh xạ mức độ rủi ro sang nhãn tiếng Việt và mã màu hiển thị
const severityLabels = {
    CRITICAL: "Nghiêm trọng",
    HIGH: "Cao",
    MEDIUM: "Trung bình",
    LOW: "Thấp",
    REVIEW: "Cần xem xét",
    INFO: "Thông tin"
};

const severityColors = {
    CRITICAL: "#dc2626",
    HIGH: "#ea580c",
    MEDIUM: "#ca8a04",
    LOW: "#16a34a",
    REVIEW: "#ca8a04",
    INFO: "#2563eb"
};

const aiLabels = {
    PASS: "Nội dung AI: đạt kiểm chứng",
    REVIEW: "Nội dung AI: cần xem xét",
    FAIL: "Nội dung AI: không đạt"
};

const aiColors = {
    PASS: "#16a34a",
    REVIEW: "#ca8a04",
    FAIL: "#dc2626"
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
 * Tạo một hàng `<tr>` chứa danh sách giá trị `<td>` và gắn vào bảng.
 * @param {HTMLElement} table - Phần tử tbody đích.
 * @param {Array<*>} values - Danh sách giá trị các cột.
 * @returns {HTMLTableRowElement} Hàng vừa tạo.
 */
function addRow(table, values) {

    const row = document.createElement("tr");

    values.forEach(value => {

        const cell = document.createElement("td");

        cell.textContent = value ?? "--";

        row.appendChild(cell);

    });

    table.appendChild(row);

    return row;
}


/**
 * Kiểm tra dữ liệu hiện tại có sử dụng Audit Engine 3.0 hay không.
 * @returns {boolean} True nếu là Engine 3.0.
 */
function isEngineV3() {
    return findingData.audit_engine_version === "3.0";
}


/**
 * Lấy mức độ rủi ro hiệu lực tùy phiên bản Engine (3.0 dùng calculated_severity).
 * @param {Object} f - Đối tượng phát hiện.
 * @returns {string} Mã mức độ rủi ro.
 */
function effectiveSeverity(f) {
    return isEngineV3()
        ? f.calculated_severity
        : f.severity;
}


/**
 * Lấy điểm rủi ro hiệu lực tùy phiên bản Engine (3.0 dùng calculated_risk_score).
 * @param {Object} f - Đối tượng phát hiện.
 * @returns {number} Điểm rủi ro.
 */
function effectiveScore(f) {
    return isEngineV3()
        ? f.calculated_risk_score
        : f.risk_score;
}


/**
 * Bật/tắt các thẻ thống kê và tùy chọn bộ lọc phù hợp với Engine 2.0 hoặc 3.0.
 */
function configureVersion() {

    const version = findingData.audit_engine_version;

    if (!["2.0", "3.0"].includes(version)) {
        throw new Error("Phiên bản Audit Engine không hợp lệ.");
    }

    const v3 = isEngineV3();

    setText("audit-engine-version", version);
    setText("ground-truth-version", version);
    setText("ground-truth-description", version);

    document.getElementById(
        "legacy-review-card"
    ).style.display = v3 ? "none" : "";

    ["medium-card", "low-card",
     "context-review-section"].forEach(id => {

        document.getElementById(id).style.display =
            v3 ? "" : "none";
    });

    const filter = document.getElementById(
        "severity-filter"
    );

    filter.value = "";

    Array.from(filter.options).forEach(option => {

        if (option.value === "REVIEW") {
            option.hidden = v3;
            option.disabled = v3;
        }

        if (["MEDIUM", "LOW"].includes(option.value)) {
            option.hidden = !v3;
            option.disabled = !v3;
        }
    });
}


/**
 * Đếm số lượng phát hiện theo từng mức độ rủi ro và cập nhật các thẻ thống kê.
 */
function renderSummary() {

    const counts = {
        CRITICAL: 0,
        HIGH: 0,
        MEDIUM: 0,
        LOW: 0,
        REVIEW: 0,
        INFO: 0
    };

    findingData.findings.forEach(finding => {

        const severity = effectiveSeverity(finding);

        if (!(severity in counts)) {
            throw new Error("Mức độ rủi ro không hợp lệ.");
        }

        counts[severity]++;

    });

    setText("total-findings", findingData.total_findings);
    setText("critical-count", counts.CRITICAL);
    setText("high-count", counts.HIGH);
    setText("review-count", counts.REVIEW);
    setText("info-count", counts.INFO);
    setText("medium-count", counts.MEDIUM);
    setText("low-count", counts.LOW);

    setText(
        "context-review-count",
        findingData.findings.filter(
            f => f.requires_context_review === true
        ).length
    );
}


/**
 * Lọc danh sách phát hiện theo từ khóa, mức độ, hướng lưu lượng,
 * sắp xếp theo điểm rủi ro giảm dần và render vào bảng HTML.
 */
function renderFindings() {

    const search = document.getElementById(
        "finding-search"
    ).value.trim().toLowerCase();

    const severity = document.getElementById(
        "severity-filter"
    ).value;

    const direction = document.getElementById(
        "direction-filter"
    ).value;

    const table = document.getElementById(
        "finding-table"
    );

    table.replaceChildren();

    document.getElementById(
        "finding-detail"
    ).hidden = true;

    const filtered = findingData.findings.filter(f => {

        const text = [
            f.group_name,
            f.group_id,
            f.service,
            f.rule_id,
            f.finding_id,
            f.port
        ].join(" ").toLowerCase();

        return text.includes(search)
            && (!severity || effectiveSeverity(f) === severity)
            && (!direction || f.direction === direction);

    });

    filtered.sort(
        (a, b) => effectiveScore(b) - effectiveScore(a)
    );

    setText(
        "display-count",
        `Hiển thị ${filtered.length}/${findingData.total_findings} phát hiện`
    );

    if (!filtered.length) {

        const row = addRow(
            table,
            ["Không tìm thấy phát hiện phù hợp."]
        );

        row.cells[0].colSpan = 9;

        return;
    }

    filtered.forEach(f => {

        const row = addRow(table, [

            f.rule_id,

            f.group_name,

            f.service === "ALL"
                ? "Tất cả dịch vụ"
                : f.service,

            f.direction === "inbound"
                ? "Đi vào"
                : "Đi ra",

            f.port ?? "Không áp dụng",

            (f.sources || []).join(", "),

            severityLabels[effectiveSeverity(f)] || effectiveSeverity(f),

            effectiveScore(f)

        ]);

        row.cells[6].style.color =
            severityColors[effectiveSeverity(f)];

        row.cells[6].style.fontWeight = "bold";

        row.cells[7].style.color =
            severityColors[effectiveSeverity(f)];

        row.cells[7].style.fontWeight = "bold";

        const cell = document.createElement("td");

        const button = document.createElement("button");

        button.className = "detail-button";

        button.textContent = "Xem chi tiết";

        button.addEventListener("click", () => {
            showFinding(f);
        });

        cell.appendChild(button);
        row.appendChild(cell);

    });
}


/**
 * Hiển thị linh hoạt giá trị chi tiết (mảng thành danh sách `<ul>`,
 * object thành JSON `<pre>`, hoặc chuỗi/số thành văn bản).
 * @param {string} id - ID phần tử chứa.
 * @param {*} value - Dữ liệu cần hiển thị.
 */
function viText(value) {
    return window.ViText ? window.ViText.translate(value) : value;
}


function renderDetailValue(id, value) {

    const vi = window.ViText ? window.ViText.translate : (text => text);
    const container = document.getElementById(id);
    container.replaceChildren();

    if (Array.isArray(value)) {

        const list = document.createElement("ul");

        value.forEach(item => {

            const li = document.createElement("li");

            li.textContent = typeof item === "object"
                ? JSON.stringify(item)
                : vi(String(item));

            list.appendChild(li);
        });

        container.appendChild(list);

    } else if (value && typeof value === "object") {

        const pre = document.createElement("pre");

        pre.style.whiteSpace = "pre-wrap";
        pre.style.overflowWrap = "anywhere";

        pre.textContent = JSON.stringify(value, null, 2);

        container.appendChild(pre);

    } else {

        container.textContent = vi(value ?? "--");
    }
}


/**
 * Hiển thị phần phân tích rủi ro chi tiết theo Ground Truth 3.0
 * (các thành phần điểm E/S/D/P, bằng chứng, ảnh hưởng, hướng dẫn khắc phục).
 * @param {Object} f - Đối tượng phát hiện.
 */
function renderRiskDetails(f) {

    const section = document.getElementById(
        "detail-v3-section"
    );

    section.hidden = true;

    if (!isEngineV3()) {
        return;
    }

    const details = f.audit_details;

    if (!details || !details.RiskAssessment
        || !details.RiskClassification) {

        throw new Error("Thiếu dữ liệu đánh giá rủi ro.");
    }

    const risk = details.RiskAssessment;
    const classification = details.RiskClassification;

    setText("detail-risk-model", risk.model_version);
    setText("detail-risk-formula", risk.formula);

    setText(
        "detail-assessment-status",
        viText(classification.status)
    );

    setText(
        "detail-context-review",
        f.requires_context_review ? "Có" : "Không"
    );

    const labels = {
        exposure: "Mức độ phơi nhiễm (E)",
        service_sensitivity: "Độ nhạy cảm dịch vụ (S)",
        traffic_direction: "Chiều lưu lượng (D)",
        permission_scope: "Phạm vi quyền truy cập (P)"
    };

    const components = document.getElementById(
        "detail-risk-components"
    );

    components.replaceChildren();

    Object.entries(risk.components).forEach(
        ([key, component]) => {

            const block = document.createElement("div");
            block.className = "risk-component";

            const label = document.createElement("p");

            label.textContent =
                (labels[key] || key)
                + ": "
                + component.score
                + "/"
                + component.max_score;

            const progress = document.createElement(
                "progress"
            );

            progress.max = component.max_score;
            progress.value = component.score;
            progress.style.width = "100%";

            const reason = document.createElement("p");

            reason.textContent = viText(component.reason);

            block.append(label, progress, reason);
            components.appendChild(block);
        }
    );

    renderDetailValue(
        "detail-detection-evidence",
        details.DetectionEvidence
    );

    renderDetailValue(
        "detail-security-objective",
        details.SecurityObjective
    );

    renderDetailValue(
        "detail-potential-impact",
        details.PotentialImpact
    );

    renderDetailValue(
        "detail-remediation-steps",
        details.RemediationSteps
    );

    renderDetailValue(
        "detail-verification-criteria",
        details.VerificationCriteria
    );

    renderDetailValue(
        "detail-limitations",
        details.Limitations
    );

    renderDetailValue(
        "detail-references",
        details.References
    );

    section.hidden = false;
}


/**
 * Hiển thị toàn bộ khung chi tiết của một phát hiện bảo mật (cả phần quy tắc và phân tích AI).
 * @param {Object} f - Đối tượng phát hiện.
 */
function showFinding(f) {

    renderRiskDetails(f);

    setText(
        "detail-title",
        f.rule_id + " - " + f.group_name
    );

    setText("detail-id", f.finding_id);
    setText("detail-group", f.group_id);
    setText("detail-vpc", f.vpc_id);

    setText(
        "detail-severity",
        severityLabels[effectiveSeverity(f)] || effectiveSeverity(f)
    );

    setText(
        "detail-score",
        effectiveScore(f) + "/100"
    );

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

    document.getElementById(
        "detail-severity"
    ).style.color = severityColors[effectiveSeverity(f)];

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

    } else {

        items.forEach(reason => {

            const li = document.createElement("li");

            li.textContent = typeof reason === "string"
                ? reason
                : JSON.stringify(reason);

            reasons.appendChild(li);

        });
    }

    renderRuleFacts(f);
    renderRemediation(f);
    renderEditRule(f);

    const panel = document.getElementById(
        "finding-detail"
    );

    panel.hidden = false;

    panel.scrollIntoView({
        behavior: "smooth",
        block: "start"
    });
}


/**
 * Đề xuất khắc phục từ finding: tạo yêu cầu SG_REVOKE_* chờ ADMIN phê duyệt.
 * Không gọi AWS trực tiếp; backend kiểm tra quyền, AI Validator và Safety Check.
 */
function renderRemediation(f) {

    const section = document.getElementById("remediation-section");
    const unavailable = document.getElementById("remediation-unavailable");

    if (!section) {
        return;
    }

    const sources = Array.isArray(f.sources) ? f.sources : [];
    const eligible = ["inbound", "outbound"].includes(String(f.direction).toLowerCase())
        && sources.length > 0
        && f.ai && f.ai.status !== "FAIL";

    section.hidden = !eligible;
    unavailable.hidden = eligible;

    if (!eligible) {
        return;
    }

    const select = document.getElementById("remediation-cidr");
    select.replaceChildren();

    sources.forEach(cidr => {
        const option = document.createElement("option");
        option.value = cidr;
        option.textContent = cidr;
        select.appendChild(option);
    });

    document.getElementById("remediation-justification").value =
        `Khắc phục ${f.rule_id}: ${f.issue}`.slice(0, 1000);
    document.getElementById("remediation-result").textContent = "";
    document.getElementById("remediation-submit").disabled = false;

    document.getElementById("remediation-submit").onclick = async () => {

        const result = document.getElementById("remediation-result");
        const submit = document.getElementById("remediation-submit");
        result.textContent = "Đang gửi yêu cầu...";
        submit.disabled = true;

        try {
            const response = await fetch("/api/changes/from-finding", {
                method: "POST",
                credentials: "same-origin",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    run_id: findingData.run_id,
                    finding_id: f.finding_id,
                    cidr: select.value,
                    justification: document.getElementById("remediation-justification").value
                })
            });

            const body = await response.json();

            if (!response.ok || body.status !== "SUCCESS") {
                const details = body.details && body.details.items
                    ? " " + body.details.items.map(i => `[${Admin.levelLabel(i.level)}] ${Admin.safetyLabel(i.code)}: ${i.message}`).join("; ")
                    : "";
                result.textContent = (body.message || "Không thể tạo đề xuất.") + details;
                return;
            }

            result.replaceChildren(
                `${body.message} AWS chưa thay đổi. `,
                Admin.el("a", { href: `/changes#request-${body.data.request_id}` },
                    `Mở yêu cầu #${body.data.request_id} để duyệt và thực thi →`));

        } catch (error) {
            result.textContent = error.message;
        } finally {
            submit.disabled = false;
        }
    };
}


/** Tóm tắt rule gây lỗi (chiều, giao thức, dải cổng thật, dải IP) phía trên hai cách sửa. */
function renderRuleFacts(f) {

    const list = document.getElementById("rule-facts");

    if (!list) {
        return;
    }

    const allTraffic = f.protocol === "-1";
    const ports = f.from_port === f.to_port ? f.from_port : `${f.from_port}-${f.to_port}`;

    const facts = [
        ["Chiều", f.direction === "inbound" ? "Đi vào" : "Đi ra"],
        ["Giao thức", allTraffic ? "Tất cả" : String(f.protocol).toUpperCase()],
        ["Cổng đang mở", allTraffic ? "Tất cả" : ports ?? "--"],
        ["Dải IP", (f.sources || []).join(", ") || "--"]
    ];

    list.replaceChildren(...facts.map(([label, value]) => {
        const item = document.createElement("div");
        const term = document.createElement("dt");
        const detail = document.createElement("dd");
        term.textContent = label;
        detail.textContent = value;
        item.append(term, detail);
        return item;
    }));
}


/**
 * Nút "Sửa trong Hạ tầng AWS": mở form thêm rule điền sẵn thông tin rule gây lỗi.
 * AWS không sửa rule tại chỗ ở đây: rule mới được thêm, rule cũ (replaces) được thu hồi bằng yêu cầu riêng.
 */
function renderEditRule(f) {

    const section = document.getElementById("edit-rule-section");

    if (!section) {
        return;
    }

    const direction = String(f.direction).toLowerCase();
    const sources = Array.isArray(f.sources) ? f.sources : [];

    section.hidden = !["inbound", "outbound"].includes(direction) || !sources.length;

    if (section.hidden) {
        return;
    }

    const select = document.getElementById("edit-rule-cidr");

    select.replaceChildren(...sources.map(cidr => {
        const option = document.createElement("option");
        option.value = cidr;
        option.textContent = cidr;
        return option;
    }));

    // Chỉ hỏi khi rule có nhiều dải IP.
    document.getElementById("edit-rule-cidr-label").hidden = sources.length === 1;

    document.getElementById("edit-rule").onclick = () => {

        const suffix = direction === "inbound" ? "INGRESS" : "EGRESS";
        const parameters = {
            group_id: f.group_id,
            protocol: f.protocol,
            cidr: select.value
        };

        if (f.protocol !== "-1") {
            parameters.from_port = f.from_port;
            parameters.to_port = f.to_port;
        }

        sessionStorage.setItem("prefillChange", JSON.stringify({
            action_type: `SG_AUTHORIZE_${suffix}`,
            parameters,
            replaces: { action_type: `SG_REVOKE_${suffix}`, parameters },
            note: `Khắc phục ${f.rule_id}: ${f.issue}`.slice(0, 900)
        }));

        window.location.href = "/infrastructure";
    };
}


/**
 * Tải dữ liệu kiểm toán từ /api/findings, cấu hình phiên bản,
 * render bảng phát hiện và gắn sự kiện cho ô tìm kiếm/bộ lọc.
 */
async function loadFindings() {

    try {

        const response = await fetch("/api/findings", {
            cache: "no-store"
        });

        const result = await response.json();

        if (!response.ok || result.status !== "SUCCESS") {

            throw new Error(
                result.message || "Không thể tải dữ liệu."
            );
        }

        findingData = result.data;

        setText("run-id", findingData.run_id);
        setText("integrity", findingData.integrity);

        configureVersion();
        renderSummary();
        renderFindings();

        document.getElementById(
            "finding-search"
        ).addEventListener("input", renderFindings);

        document.getElementById(
            "severity-filter"
        ).addEventListener("change", renderFindings);

        document.getElementById(
            "direction-filter"
        ).addEventListener("change", renderFindings);

        document.getElementById("close-finding").addEventListener("click", () => {
            document.getElementById("finding-detail").hidden = true;
            document.getElementById("finding-search").scrollIntoView({ behavior: "smooth", block: "center" });
        });

        setText(
            "finding-status",
            "Đã tải kết quả kiểm toán"
        );

        // Mở thẳng một phát hiện từ trang khác: /findings#<finding_id>
        const wanted = window.location.hash.slice(1);
        if (wanted) {
            const found = findingData.findings.find(f => f.finding_id === wanted);
            if (found) {
                showFinding(found);
            } else {
                setText("finding-error",
                    "Phát hiện này không còn trong lần kiểm toán mới nhất: có thể đã được sửa. Dưới đây là danh sách hiện tại.");
            }
        }

    } catch (error) {

        setText("finding-status", "Lỗi tải dữ liệu");
        setText("finding-error", error.message);

        document.getElementById(
            "finding-status"
        ).style.color = "#dc2626";
    }
}


document.addEventListener(
    "DOMContentLoaded",
    loadFindings
);
