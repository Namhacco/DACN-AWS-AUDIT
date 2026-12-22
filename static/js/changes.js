/**
 * Approval Center (ADMIN) / Yêu cầu thay đổi (EMPLOYEE).
 * Nút chỉ là giao diện: backend kiểm tra Role, quyền, trạng thái và Safety Check.
 */
"use strict";

(() => {

    const { api, el, formatTime, toast, confirmAction } = Admin;

    const isAdmin = document.body.dataset.role === "ADMIN";
    const userId = Number(document.body.dataset.userId);

    const STATUS_LABELS = {
        PENDING_APPROVAL: ["Chờ phê duyệt", "badge-warning"],
        APPROVED: ["Đã phê duyệt", "badge-admin"],
        EXECUTING: ["Đang thực thi", "badge-warning"],
        SUCCEEDED: ["Thành công – đã xác minh", "badge-success"],
        FAILED: ["Thất bại", "badge-danger"],
        VERIFICATION_FAILED: ["Xác minh thất bại", "badge-danger"],
        REJECTED: ["Bị từ chối", "badge-danger"],
        CANCELLED: ["Đã hủy", ""]
    };

    let current = null;

    function statusBadge(status) {
        const [label, cls] = STATUS_LABELS[status] || [status, ""];
        return el("span", { class: `status-badge ${cls}` }, label);
    }

    async function postJson(url, body) {
        const response = await fetch(url, {
            method: "POST",
            credentials: "same-origin",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(body || {})
        });
        let result = {};
        try { result = await response.json(); } catch { /* bỏ qua */ }
        return { ok: response.ok && result.status === "SUCCESS", status: response.status, result };
    }

    async function loadList() {
        const status = document.getElementById("filter-status").value;
        const body = document.getElementById("changes-body");
        try {
            const result = await api(`/api/changes${status ? `?status=${encodeURIComponent(status)}` : ""}`);
            body.replaceChildren();
            for (const item of result.data) {
                body.append(el("tr", {},
                    el("td", {}, item.request_id),
                    el("td", {}, item.action_label),
                    el("td", {}, item.resource_id || "--"),
                    el("td", {}, Admin.levelLabel(item.risk_level)),
                    el("td", {}, item.source === "AI" ? "AI đề xuất" : "Thủ công"),
                    el("td", {}, item.requested_by_name),
                    el("td", {}, formatTime(item.requested_at)),
                    el("td", {}, statusBadge(item.status)),
                    el("td", {}, el("button", { type: "button", class: "btn-secondary", onclick: () => showDetail(item.request_id).catch((error) => {
                        document.getElementById("changes-error").textContent = error.message;
                    }) }, "Xem"))
                ));
            }
            if (!result.data.length) {
                body.append(el("tr", {}, el("td", { colspan: 9 }, "Chưa có yêu cầu nào.")));
            }
            document.getElementById("changes-status").textContent = `${result.data.length} yêu cầu`;
            document.getElementById("changes-error").textContent = "";
        } catch (error) {
            document.getElementById("changes-error").textContent = error.message;
        }
    }

    async function loadAlerts() {
        if (!isAdmin) return;
        const list = document.getElementById("change-alerts");
        try {
            const result = await api("/api/changes/alerts");
            list.replaceChildren();
            for (const alert of result.data) {
                list.append(el("li", {},
                    el("strong", {}, `[${Admin.levelLabel(alert.level)}] #${alert.request.request_id} ${alert.request.action_label}: `),
                    alert.message));
            }
            if (!result.data.length) list.append(el("li", {}, "Không có cảnh báo."));
        } catch (error) {
            list.replaceChildren(el("li", {}, error.message));
        }
    }

    function renderSafety(safety) {
        const list = document.getElementById("detail-safety");
        list.replaceChildren();
        list.append(el("li", {}, `Kết quả: ${Admin.levelLabel(safety.result)} · Rủi ro: ${Admin.levelLabel(safety.risk)}`));
        for (const item of safety.items) {
            list.append(Admin.safetyItem(item));
        }
    }

    function renderAckList(codes) {
        const container = document.getElementById("ack-list");
        container.replaceChildren();
        for (const code of codes) {
            container.append(el("label", { class: "checkbox-label" },
                el("input", { type: "checkbox", class: "ack", value: code }),
                `Tôi đã đọc và chấp nhận cảnh báo: ${Admin.safetyLabel(code)}`));
        }
    }

    function actionButton(label, cls, handler) {
        return el("button", { type: "button", class: cls, onclick: handler }, label);
    }

    async function runAction(url, body, successText) {
        const errorBox = document.getElementById("detail-error");
        errorBox.textContent = "";
        const { ok, result } = await postJson(url, body);

        if (!ok) {
            errorBox.textContent = result.message || "Thao tác thất bại.";
            if (result.details && result.details.safety) renderSafety(result.details.safety);
            else if (result.details && result.details.items) renderSafety(result.details);
            if (result.details && result.details.missing) {
                const pending = new Set(result.details.missing);
                const existing = [...document.querySelectorAll(".ack")].map((i) => i.value);
                renderAckList([...new Set([...existing, ...pending])]);
            }
            return;
        }

        toast(result.message || successText, result.data.status === "SUCCEEDED" || result.data.status === "APPROVED" ? "success" : "error");
        await Promise.all([loadList(), loadAlerts()]);
        window.SidebarBadges?.refresh();
        await showDetail(result.data.request_id);
    }

    async function showDetail(requestId) {
        const panel = document.getElementById("change-detail");
        document.getElementById("detail-error").textContent = "";

        const result = await api(`/api/changes/${requestId}`);
        current = result.data;
        panel.hidden = false;

        document.getElementById("detail-title").textContent = `Yêu cầu #${current.request_id}: ${current.action_label}`;

        const info = document.getElementById("detail-info");
        info.replaceChildren(
            el("li", {}, "Trạng thái: ", statusBadge(current.status)),
            el("li", {}, `Account / Region: ${current.account_id} / ${current.region}`),
            el("li", {}, `Tài nguyên: ${current.resource_type} ${current.resource_id || ""}`),
            el("li", {}, `Rủi ro: ${Admin.levelLabel(current.risk_level)} · Nguồn: ${current.source === "AI" ? "AI đề xuất" : "Thủ công"}${current.finding_id ? ` (finding ${current.finding_id.slice(0, 12)}…)` : ""}`),
            el("li", {}, `Người tạo: ${current.requested_by_name} lúc ${formatTime(current.requested_at)}`),
            el("li", {}, `Lý do: ${current.justification}`),
            el("li", {}, `Phê duyệt: ${current.reviewed_by_name || "--"} ${current.reviewed_at ? formatTime(current.reviewed_at) : ""}` +
                `${current.self_approved ? " (TỰ PHÊ DUYỆT)" : ""} ${current.review_comment ? `– ${current.review_comment}` : ""}`),
            el("li", {}, `Thực thi: ${current.executed_by_name || "--"} ${current.completed_at ? `· hoàn tất ${formatTime(current.completed_at)}` : ""}` +
                `${current.error_code ? ` · lỗi ${current.error_code}` : ""}`)
        );

        document.getElementById("detail-params").textContent = JSON.stringify(current.parameters, null, 2);
        document.getElementById("detail-result").textContent = current.execution_result
            ? JSON.stringify(current.execution_result, null, 2) : "Chưa thực thi.";
        renderSafety(current.safety);

        const reviewForm = document.getElementById("review-form");
        const actions = document.getElementById("detail-actions");
        actions.replaceChildren();
        reviewForm.hidden = true;

        const canReview = isAdmin && current.status === "PENDING_APPROVAL";

        if (canReview) {
            reviewForm.hidden = false;
            const codes = current.safety.items.filter((i) => i.level === "WARN").map((i) => i.code);
            if (current.requested_by === userId && !codes.includes("SELF_APPROVAL")) codes.push("SELF_APPROVAL");
            renderAckList(codes);

            actions.append(
                actionButton("Phê duyệt", "btn-primary", () => runAction(
                    `/api/changes/${current.request_id}/approve`,
                    {
                        comment: document.getElementById("review-comment").value,
                        acknowledged_warnings: [...document.querySelectorAll(".ack:checked")].map((i) => i.value)
                    },
                    "Đã phê duyệt.")),
                actionButton("Từ chối", "btn-danger", () => runAction(
                    `/api/changes/${current.request_id}/reject`,
                    { comment: document.getElementById("review-comment").value },
                    "Đã từ chối."))
            );
        }

        if (isAdmin && current.status === "APPROVED") {
            reviewForm.hidden = false;
            renderAckList([]);
            actions.append(actionButton("Từ chối (thu hồi phê duyệt)", "btn-danger", () => runAction(
                `/api/changes/${current.request_id}/reject`,
                { comment: document.getElementById("review-comment").value }, "Đã từ chối.")));
        }

        if (current.status === "APPROVED") {
            actions.append(actionButton("Thực thi trên AWS", "btn-warning", async () => {
                const confirmed = await confirmAction({
                    title: "Thực thi thay đổi trên AWS",
                    message: `Gọi AWS API thật cho "${current.action_label}" (${current.resource_id || "tài nguyên mới"}) ` +
                        `tại ${current.account_id}/${current.region}. Hệ thống sẽ xác minh lại trạng thái sau khi thực thi.`,
                    confirmLabel: "Thực thi",
                    danger: current.risk_level === "HIGH"
                });
                if (confirmed) {
                    document.getElementById("changes-status").textContent = "Đang thực thi và xác minh...";
                    await runAction(`/api/changes/${current.request_id}/execute`, {}, "Đã thực thi.");
                    // Theo dõi kiểm toán lại tự động sau thay đổi.
                    Admin.watchAudit(document.getElementById("audit-live"), () => loadAlerts());
                }
            }));
        }

        if (current.requested_by === userId && ["PENDING_APPROVAL", "APPROVED"].includes(current.status)) {
            actions.append(actionButton("Hủy yêu cầu", "btn-secondary", () => runAction(
                `/api/changes/${current.request_id}/cancel`, {}, "Đã hủy.")));
        }

        panel.scrollIntoView({ behavior: "smooth" });
    }

    document.addEventListener("DOMContentLoaded", () => {
        document.getElementById("filter-status").addEventListener("change", loadList);
        document.getElementById("close-detail").addEventListener("click", () => {
            document.getElementById("change-detail").hidden = true;
        });
        loadList();
        loadAlerts();
        Admin.watchAudit(document.getElementById("audit-live"));

        // Gần thời gian thực: làm mới danh sách mỗi 20 giây khi tab đang hiển thị.
        setInterval(() => {
            if (!document.hidden) {
                loadList();
                loadAlerts();
            }
        }, 20000);
    });

})();
