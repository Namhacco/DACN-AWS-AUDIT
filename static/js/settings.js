/**
 * Quản lý trang Cài đặt hệ thống (/settings).
 * Kiểm tra trạng thái kết nối AWS STS, Ollama, mô hình AI, Ground Truth 3.0 (/api/settings)
 * và quản lý cấu hình lịch kiểm toán tự động hằng ngày (/api/scheduler).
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
 * Cập nhật nhãn trạng thái và màu sắc xanh/đỏ dựa trên cờ boolean.
 * @param {string} id - ID phần tử DOM.
 * @param {boolean} success - Trạng thái đạt hay lỗi.
 * @param {string} positive - Nhãn khi đạt.
 * @param {string} negative - Nhãn khi lỗi.
 */
function setStatus(id, success, positive, negative) {

    const element = document.getElementById(id);

    element.textContent = success ? positive : negative;

    element.style.color = success
        ? "#16a34a"
        : "#dc2626";
}


/**
 * Render bảng thông tin môi trường hệ thống, phiên bản thuật toán và Ground Truth.
 * @param {Object} data - Dữ liệu cấu hình từ /api/settings.
 */
function renderSystemTable(data) {

    const table = document.getElementById("system-table");

    table.replaceChildren();

    const rows = [
        ["Tên hệ thống", data.system.name],
        ["Phiên bản", data.system.version],
        ["Hệ điều hành", data.system.operating_system],
        ["Python", data.system.python_version],
        ["Flask", data.system.flask_version],
        ["Boto3", data.system.boto3_version],
        ["Chế độ kiểm toán", data.system.mode],
        ["Quy trình kiểm toán", data.system.access_mode],
        [
            "Tự động khắc phục",
            data.system.automatic_remediation
                ? "Có"
                : "Không"
        ],
        [
            "Audit Engine",
            data.algorithms.audit_engine_version
        ],
        [
            "Audit Ground Truth",
            data.algorithms.audit_ground_truth_version
        ],
        [
            "AI Validator",
            data.algorithms.ai_validator_version
        ],
        [
            "AI Ground Truth",
            data.algorithms.ai_ground_truth_version
        ],
        [
            "Risk Scoring Model",
            data.algorithms.risk_scoring_model_version
        ],
        [
            "Risk Classification",
            data.algorithms.risk_classification_version
        ],
        [
            "Risk Model Status",
            data.algorithms.risk_model_status
        ],
        [
            "Ground Truth (file)",
            data.ground_truth.version ?? "--"
        ],
        [
            "Ground Truth Rule Count",
            data.ground_truth.rule_count
        ],
        [
            "Ground Truth Check",
            data.ground_truth.status
        ]
    ];

    rows.forEach(([name, value]) => {

        const row = document.createElement("tr");

        const nameCell = document.createElement("td");

        const valueCell = document.createElement("td");

        nameCell.textContent = name;

        valueCell.textContent = value;

        row.append(nameCell, valueCell);

        table.appendChild(row);

    });

}


/**
 * Gọi API /api/settings để kiểm tra kết nối AWS STS, Ollama, AI model và Ground Truth,
 * sau đó cập nhật các thẻ trạng thái và bảng cấu hình hệ thống.
 */
async function loadSettings() {

    const button = document.getElementById(
        "refresh-settings"
    );

    button.disabled = true;

    button.textContent = "Đang kiểm tra...";

    setText("settings-status", "Đang kiểm tra...");

    setText("settings-error", "");

    [
        "aws-status",
        "ollama-status",
        "model-status",
        "ground-status"
    ].forEach(id => {
        setText(id, "--");
        document.getElementById(id).style.color = "";
    });

    try {

        const response = await fetch(
            "/api/settings",
            { cache: "no-store" }
        );

        const result = await response.json();

        if (!response.ok || result.status !== "SUCCESS") {
            throw new Error(
                result.message || "Không thể tải cấu hình."
            );
        }

        const data = result.data;

        const groundTruthReady =
            data.ground_truth.file_exists === true &&
            data.ground_truth.version_valid === true &&
            data.ground_truth.status === "PASS" &&
            data.ground_truth.rule_count === 9 &&
            data.ground_truth.version ===
                data.algorithms.audit_ground_truth_version;

        const awsConnected =
            data.aws.status === "CONNECTED";

        const ollamaConnected =
            data.ai.status === "CONNECTED";

        setStatus(
            "aws-status",
            awsConnected,
            "Đã kết nối",
            "Lỗi kết nối"
        );

        setStatus(
            "ollama-status",
            ollamaConnected,
            "Đã kết nối",
            "Lỗi kết nối"
        );

        setStatus(
            "model-status",
            data.ai.model_available,
            "Sẵn sàng",
            "Chưa xác nhận"
        );

        setStatus(
            "ground-status",
            groundTruthReady,
            "\u0110\u1ea1t",
            "C\u1ea7n ki\u1ec3m tra"
        );

        setText("aws-region", data.aws.region);

        const account = data.aws.account_id;

        setText(
            "aws-account",
            account
                ? "********" + account.slice(-4)
                : "--"
        );

        setText("aws-message", data.aws.message);

        setText("ai-model", data.ai.model);

        setText("ai-message", data.ai.message);

        setText(
            "checked-at",
            new Date(data.checked_at)
                .toLocaleString("vi-VN")
        );

        renderSystemTable(data);

        const ready =
            awsConnected &&
            ollamaConnected &&
            data.ai.model_available &&
            groundTruthReady;

        setStatus(
            "settings-status",
            ready,
            "Kiểm tra kết nối thành công",
            "Cần kiểm tra dịch vụ"
        );

    } catch (error) {

        setText("settings-error", error.message);

        setStatus(
            "settings-status",
            false,
            "",
            "Lỗi tải dữ liệu"
        );

        [
            "aws-region",
            "aws-account",
            "aws-message",
            "ai-model",
            "ai-message",
            "checked-at"
        ].forEach(id => setText(id, "--"));

        document.getElementById(
            "system-table"
        ).replaceChildren();

    } finally {

        button.disabled = false;

        button.textContent = "Kiểm tra lại kết nối";

    }

}


document.addEventListener("DOMContentLoaded", () => {

    document.getElementById(
        "refresh-settings"
    ).addEventListener("click", loadSettings);

    loadSettings();

});
// ==================================================
// QUAN LY LICH KIEM TOAN AWS TU DONG
// ==================================================

/**
 * Hiển thị cấu hình và trạng thái hoạt động hiện tại của Scheduler lên giao diện.
 * @param {Object} data - Dữ liệu config và scheduler từ /api/scheduler.
 */
function renderScheduler(data) {

    const config = data.config;
    const scheduler = data.scheduler;

    setText(
        "scheduler-engine-version",
        scheduler.audit_engine_version ?? "--"
    );

    setText(
        "scheduler-validator-version",
        scheduler.ai_validator_version ?? "--"
    );

    setText(
        "scheduler-audit-gt",
        scheduler.audit_ground_truth_version ?? "--"
    );

    setText(
        "scheduler-ai-gt",
        scheduler.ai_ground_truth_version ?? "--"
    );

    document.getElementById(
        "scheduler-toggle"
    ).checked = config.enabled;

    document.getElementById(
        "after-change-toggle"
    ).checked = config.after_change !== false;

    document.getElementById(
        "scheduler-mode"
    ).value = config.mode || "daily";

    document.getElementById(
        "scheduler-interval"
    ).value = config.interval_minutes ?? 60;

    updateSchedulerModeFields();

    document.getElementById(
        "scheduler-time"
    ).value = (
        String(config.hour).padStart(2, "0")
        + ":"
        + String(config.minute).padStart(2, "0")
    );

    setStatus(
        "scheduler-status",
        scheduler.scheduler_running,
        "Đang hoạt động",
        "Chưa hoạt động"
    );

    const enabledElement = document.getElementById(
        "scheduler-enabled"
    );

    enabledElement.textContent = scheduler.enabled
        ? "Đã bật"
        : "Đã tắt";

    enabledElement.style.color = scheduler.enabled
        ? "#16a34a"
        : "#64748b";

    setText(
        "scheduler-next-run",
        scheduler.next_run_at
            ? new Date(
                scheduler.next_run_at
              ).toLocaleString("vi-VN", {
                  timeZone: "Asia/Ho_Chi_Minh"
              })
            : "Chưa thiết lập"
    );

    document.getElementById(
        "scheduler-controls"
    ).disabled = !scheduler.scheduler_running;

}


/**
 * Hien o nhap chu ky (phut) hoac gio chay tuy che do dinh ky dang chon.
 */
function updateSchedulerModeFields() {

    const daily = document.getElementById("scheduler-mode").value === "daily";

    document.getElementById("scheduler-interval-row").hidden = daily;
    document.getElementById("scheduler-time-row").hidden = !daily;
}


// ==================================================
// DOC TRANG THAI SCHEDULER
// ==================================================

/**
 * Gọi GET /api/scheduler để lấy trạng thái bộ lập lịch kiểm toán tự động.
 */
async function loadScheduler() {

    const controls = document.getElementById(
        "scheduler-controls"
    );

    controls.disabled = true;

    setText("scheduler-message", "");
    setText("scheduler-error", "");

    try {

        const response = await fetch(
            "/api/scheduler",
            { cache: "no-store" }
        );

        const result = await response.json();

        if (
            !response.ok ||
            result.status !== "SUCCESS"
        ) {

            throw new Error(
                result.message ||
                "Không thể tải lịch kiểm toán."
            );

        }

        renderScheduler(result.data);

    } catch (error) {

        setText(
            "scheduler-error",
            error.message
        );

        setText(
            "scheduler-status",
            "Không thể xác nhận trạng thái"
        );

        setText("scheduler-enabled", "--");

        setText("scheduler-next-run", "--");
        setText("scheduler-engine-version", "--");
        setText("scheduler-validator-version", "--");
        setText("scheduler-audit-gt", "--");
        setText("scheduler-ai-gt", "--");

        controls.disabled = true;

    }

}


// ==================================================
// LUU LICH KIEM TOAN
// ==================================================

/**
 * Kiểm tra định dạng giờ HH:MM và gửi POST /api/scheduler để lưu cấu hình lịch kiểm toán tự động.
 * @param {SubmitEvent} event - Sự kiện submit form.
 */
async function saveScheduler(event) {

    event.preventDefault();

    const controls = document.getElementById(
        "scheduler-controls"
    );

    const enabled = document.getElementById(
        "scheduler-toggle"
    ).checked;

    const time = document.getElementById(
        "scheduler-time"
    ).value;

    const mode = document.getElementById(
        "scheduler-mode"
    ).value;

    const intervalMinutes = Number(
        document.getElementById("scheduler-interval").value
    );

    const afterChange = document.getElementById(
        "after-change-toggle"
    ).checked;

    setText("scheduler-message", "");
    setText("scheduler-error", "");

    if (
        mode === "interval"
        && !(Number.isInteger(intervalMinutes) && intervalMinutes >= 15 && intervalMinutes <= 1440)
    ) {

        setText(
            "scheduler-error",
            "Chu kỳ phải là số nguyên từ 15 đến 1440 phút."
        );

        return;
    }

    if (!/^\d{2}:\d{2}$/.test(time)) {

        setText(
            "scheduler-error",
            "Vui lòng chọn thời gian hợp lệ."
        );

        return;

    }

    const [hour, minute] = time
        .split(":")
        .map(Number);

    controls.disabled = true;

    setText(
        "scheduler-message",
        "Đang lưu lịch kiểm toán..."
    );

    try {

        const response = await fetch(
            "/api/scheduler",
            {
                method: "POST",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify({
                    enabled: enabled,
                    mode: mode,
                    interval_minutes: intervalMinutes,
                    hour: hour,
                    minute: minute,
                    after_change: afterChange
                })
            }
        );

        const result = await response.json();

        if (
            !response.ok ||
            result.status !== "SUCCESS"
        ) {

            throw new Error(
                result.message ||
                "Không thể lưu lịch kiểm toán."
            );

        }

        renderScheduler(result.data);

        setText(
            "scheduler-message",
            result.message ||
            "Đã lưu lịch kiểm toán tự động."
        );

        document.getElementById(
            "scheduler-message"
        ).style.color = "#16a34a";

    } catch (error) {

        await loadScheduler();

        setText("scheduler-message", "");

        setText(
            "scheduler-error",
            error.message
        );

    }

}


// ==================================================
// KHOI TAO GIAO DIEN SCHEDULER
// ==================================================

document.addEventListener("DOMContentLoaded", () => {

    document.getElementById(
        "scheduler-form"
    ).addEventListener(
        "submit",
        saveScheduler
    );

    document.getElementById(
        "refresh-scheduler"
    ).addEventListener(
        "click",
        loadScheduler
    );

    document.getElementById(
        "scheduler-mode"
    ).addEventListener(
        "change",
        updateSchedulerModeFields
    );

    loadScheduler();

});


// ==================================================
// CHE DO DEMO SAFETY CHECK
// ==================================================

let safetyDemoActive = false;

/**
 * Hiển thị trạng thái chế độ demo và nhãn nút bật/tắt.
 * @param {Object} data - Dữ liệu từ /api/settings/safety-mode.
 */
function renderSafetyMode(data) {

    safetyDemoActive = data.active;

    setStatus(
        "safety-mode-status",
        !data.active,
        "Safety Check đầy đủ (chế độ demo tắt)",
        "Chế độ demo ĐANG BẬT"
    );

    setText(
        "safety-mode-detail",
        data.active
            ? `Bật bởi ${data.enabled_by || "--"}, tự tắt lúc ${new Date(data.until).toLocaleString("vi-VN")}.`
            : `Khi bật sẽ tự tắt sau ${data.duration_minutes} phút.`
    );

    const button = document.getElementById("safety-mode-toggle");

    button.textContent = data.active ? "Tắt chế độ demo" : "Bật chế độ demo";
    button.disabled = false;
}


/**
 * Gọi API chế độ demo; không truyền active thì chỉ đọc trạng thái.
 * @param {boolean} [active] - Trạng thái muốn đặt.
 */
async function requestSafetyMode(active) {

    const button = document.getElementById("safety-mode-toggle");

    button.disabled = true;
    setText("safety-mode-error", "");

    try {

        const response = await fetch(
            "/api/settings/safety-mode",
            active === undefined
                ? { cache: "no-store" }
                : {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ active })
                }
        );

        const result = await response.json();

        if (!response.ok || result.status !== "SUCCESS") {
            throw new Error(result.message || "Không thể cập nhật chế độ demo.");
        }

        renderSafetyMode(result.data);

    } catch (error) {

        setText("safety-mode-error", error.message);

        // Chưa đọc được trạng thái lần đầu thì giữ nút khóa.
        button.disabled = active === undefined;
    }
}


document.addEventListener("DOMContentLoaded", () => {

    document.getElementById("safety-mode-toggle").addEventListener("click", () => {

        if (!safetyDemoActive && !window.confirm(
            "Bật chế độ demo? Safety Check sẽ không chặn rule mở ra Internet cho tới khi tắt hoặc hết hạn."
        )) {
            return;
        }

        requestSafetyMode(!safetyDemoActive);
    });

    requestSafetyMode();
});
