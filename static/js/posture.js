/**
 * Quét cấu hình tài nguyên mạng (trang Hạ tầng AWS): kết quả quét và gửi
 * yêu cầu sửa cho ADMIN. Trình duyệt chỉ gửi finding_id; backend tự tính cách sửa.
 */
"use strict";

(() => {

    const { api, el, toast } = Admin;

    const BADGES = { HIGH: "badge-danger", MEDIUM: "badge-warning", LOW: "badge-employee" };

    async function sendFix(item, button) {
        const confirmed = await Admin.confirmAction({
            title: "Gửi yêu cầu sửa",
            message: `${item.fix.summary} ${item.fix.effect} Yêu cầu chỉ được thực thi sau khi ADMIN phê duyệt.`,
            confirmLabel: "Gửi yêu cầu"
        });
        if (!confirmed) return;

        button.disabled = true;
        try {
            const result = await api("/api/changes/from-posture", {
                method: "POST",
                body: { finding_id: item.finding_id, justification: `Sửa ${item.rule_id}: ${item.detail}`.slice(0, 1000) }
            });
            button.replaceWith(el("a", { href: `/changes#request-${result.data.request_id}` }, `Mở yêu cầu #${result.data.request_id} →`));
            toast(`${result.message} (#${result.data.request_id})`);
        } catch (error) {
            button.disabled = false;
            toast(error.message, "error");
        }
    }

    function row(item) {
        const button = item.fix && el("button", {
            type: "button", class: "btn-secondary btn-small", onclick: () => sendFix(item, button)
        }, "Gửi yêu cầu sửa");

        return el("tr", {},
            el("td", {}, el("span", { class: `status-badge ${BADGES[item.severity]}`, style: "white-space:nowrap" }, Admin.levelLabel(item.severity))),
            el("td", { title: item.rule_id }, item.rule_name),
            el("td", {}, item.detail),
            el("td", {}, item.fix ? `${item.fix.summary} ${item.fix.effect}` : `Xử lý bằng tay: ${item.manual}`),
            el("td", {}, button));
    }

    async function scan() {
        const button = document.getElementById("posture-scan");
        const status = document.getElementById("posture-status");
        const errorBox = document.getElementById("posture-error");
        const table = document.getElementById("posture-table");

        button.disabled = true;
        errorBox.textContent = "";
        status.textContent = "Đang quét AWS...";

        try {
            const { data } = await api("/api/infrastructure/posture");
            document.getElementById("posture-body").replaceChildren(...data.findings.map(row));
            table.hidden = !data.findings.length;
            status.textContent = `Đã chạy ${data.checked.length} luật, có ${data.findings.length} phát hiện ` +
                `(${Admin.formatTime(data.scanned_at)}).`;
            errorBox.textContent = data.skipped.length
                ? `Chưa kiểm tra được do thiếu dữ liệu AWS: ${data.skipped.map((s) => s.rule_name).join(", ")}.`
                : "";
        } catch (error) {
            table.hidden = true;
            status.textContent = "";
            errorBox.textContent = error.message;
        } finally {
            button.disabled = false;
        }
    }

    document.addEventListener("DOMContentLoaded", () => {
        document.getElementById("posture-scan").addEventListener("click", scan);
    });

})();
