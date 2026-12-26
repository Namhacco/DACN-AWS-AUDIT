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
    let currentProposal = null;

    const PROPOSAL_LABELS = {
        PROPOSED: ["Chờ xem xét", "badge-warning"],
        ACCEPTED: ["Đã duyệt", "badge-success"],
        REJECTED: ["Cần phương án khác", "badge-danger"],
        MANUAL: ["Tự sửa bằng tay", ""]
    };
    // Hành động AI có thể đề xuất phương án (backend kiểm tra lại).
    const AI_PROPOSAL_ACTIONS = ["SUBNET_CREATE", "SG_AUTHORIZE_INGRESS", "SG_AUTHORIZE_EGRESS"];

    function statusBadge(status) {
        const [label, cls] = STATUS_LABELS[status] || [status, ""];
        return el("span", { class: `status-badge ${cls}` }, label);
    }

    // ADMIN duyệt, ai có quyền thì thực thi: nút trong bảng nói rõ việc cần làm tiếp.
    function openLabel(status) {
        if (isAdmin && status === "PENDING_APPROVAL") return ["Xem và duyệt", "btn-primary"];
        if (status === "APPROVED") return ["Xem và thực thi", "btn-primary"];
        return ["Xem", "btn-secondary"];
    }

    function renderNextStep(status) {
        const box = document.getElementById("detail-next");
        const text = {
            PENDING_APPROVAL: isAdmin
                ? "Việc cần làm: đọc cảnh báo, tích xác nhận, nhập ghi chú rồi bấm Phê duyệt. AWS chưa thay đổi."
                : "Đang chờ ADMIN phê duyệt. AWS chưa thay đổi.",
            APPROVED: "Đã duyệt nhưng AWS CHƯA thay đổi. Bấm \"Thực thi trên AWS\" ở cuối khung này để áp dụng.",
            EXECUTING: "Đang thực thi trên AWS.",
            SUCCEEDED: "AWS đã thay đổi và đã được xác minh. ",
            FAILED: "Không áp dụng được. Xem lý do ở phần Kết quả, sau đó tạo yêu cầu mới nếu cần. ",
            VERIFICATION_FAILED: "AWS nhận lệnh nhưng đọc lại không khớp. Hãy kiểm tra tài nguyên ở trang Hạ tầng AWS. ",
            REJECTED: "Yêu cầu bị từ chối, AWS không thay đổi.",
            CANCELLED: "Yêu cầu đã hủy, AWS không thay đổi."
        }[status] || "";
        const link = status === "SUCCEEDED" ? Admin.pageLink("/findings", "Xem lỗ hổng sau thay đổi tại Kiểm toán bảo mật →")
            : ["FAILED", "VERIFICATION_FAILED"].includes(status) ? Admin.pageLink("/infrastructure", "Mở Hạ tầng AWS →") : null;
        box.replaceChildren(text, link || "");
    }

    /** Nhắc ngay tại chỗ khi thiếu ghi chú hoặc chưa tích cảnh báo (backend vẫn kiểm tra lại). */
    function reviewReady(commentId, ackClass, errorBox) {
        const unchecked = ackClass && document.querySelector(`.${ackClass}:not(:checked)`);
        const comment = document.getElementById(commentId);
        const missing = unchecked || (comment.value.trim().length < 5 ? comment : null);
        if (!missing) return true;
        errorBox.textContent = unchecked
            ? "Hãy đọc và tích xác nhận tất cả cảnh báo trước khi duyệt."
            : "Hãy nhập ghi chú, ít nhất 5 ký tự.";
        missing.focus();
        return false;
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
                    el("td", { class: "cell-nowrap" }, `#${item.request_id}`),
                    el("td", {}, item.action_label),
                    el("td", {}, item.resource_id || "--"),
                    el("td", {}, Admin.levelLabel(item.risk_level)),
                    el("td", {}, item.source === "AI" ? "AI đề xuất" : "Thủ công"),
                    el("td", {}, item.requested_by_name),
                    el("td", {}, formatTime(item.requested_at)),
                    el("td", {}, statusBadge(item.status)),
                    el("td", {}, el("button", { type: "button", class: `${openLabel(item.status)[1]} btn-small`, onclick: () => showDetail(item.request_id).catch((error) => {
                        document.getElementById("changes-error").textContent = error.message;
                    }) }, openLabel(item.status)[0]))
                ));
            }
            if (!result.data.length) {
                body.append(el("tr", {}, el("td", { colspan: 9 }, status ? "Không có yêu cầu nào ở trạng thái này." : "Chưa có yêu cầu nào.")));
            }
            document.getElementById("changes-status").textContent = `${result.data.length} yêu cầu`;
            document.getElementById("changes-error").textContent = "";
        } catch (error) {
            document.getElementById("changes-error").textContent = error.message;
        }
    }

    // ---------- Phương án AI ----------

    function proposalBadge(status) {
        const [label, cls] = PROPOSAL_LABELS[status] || [status, ""];
        return el("span", { class: `status-badge ${cls}` }, label);
    }

    function cidrChange(item) {
        return `${item.original_parameters.cidr || "?"} → ${item.proposed_parameters.cidr || "?"}`;
    }

    async function loadProposals() {
        const status = document.getElementById("filter-proposal").value;
        const body = document.getElementById("proposals-body");
        const errorBox = document.getElementById("proposals-error");
        try {
            const result = await api(`/api/proposals${status ? `?status=${encodeURIComponent(status)}` : ""}`);
            body.replaceChildren();
            for (const item of result.data) {
                body.append(el("tr", {},
                    el("td", {}, item.proposal_id),
                    el("td", {}, item.action_label),
                    el("td", {}, cidrChange(item)),
                    el("td", {}, `${item.attempt}/${item.max_attempts}`),
                    el("td", {}, item.requested_by_name),
                    el("td", {}, formatTime(item.requested_at)),
                    el("td", {}, proposalBadge(item.status)),
                    el("td", {}, el("button", { type: "button", class: "btn-secondary", onclick: () => showProposal(item.proposal_id).catch((error) => {
                        errorBox.textContent = error.message;
                    }) }, "Xem"))
                ));
            }
            if (!result.data.length) {
                body.append(el("tr", {}, el("td", { colspan: 8 }, "Không có phương án nào.")));
            }
            errorBox.textContent = "";
        } catch (error) {
            errorBox.textContent = error.message;
        }
    }

    function renderProposalAck(codes, keepTicks = false) {
        const container = document.getElementById("proposal-ack");
        const ticked = keepTicks && [...container.querySelectorAll(":checked")].map((i) => i.value);
        container.replaceChildren();
        for (const code of codes) {
            container.append(el("label", { class: "checkbox-label" },
                el("input", { type: "checkbox", class: "proposal-ack", value: code, checked: Boolean(ticked && ticked.includes(code)) }),
                `Tôi đã đọc và chấp nhận cảnh báo: ${Admin.safetyLabel(code)}`));
        }
    }

    async function proposalAction(url, body, busyText) {
        const errorBox = document.getElementById("proposal-error");
        const buttons = document.querySelectorAll("#proposal-actions button");
        errorBox.textContent = busyText || "";
        buttons.forEach((b) => { b.disabled = true; });
        try {
            const { ok, result } = await postJson(url, body);
            if (!ok) {
                errorBox.textContent = result.message || "Thao tác thất bại.";
                if (result.details && result.details.missing) {
                    const existing = [...document.querySelectorAll(".proposal-ack")].map((i) => i.value);
                    renderProposalAck([...new Set([...existing, ...result.details.missing])], true);
                }
                return null;
            }
            errorBox.textContent = "";
            toast(result.message || "Đã xử lý.");
            window.SidebarBadges?.refresh();
            await Promise.all([loadProposals(), loadList()]);
            return result.data;
        } finally {
            buttons.forEach((b) => { b.disabled = false; });
        }
    }

    async function showProposal(proposalId) {
        const panel = document.getElementById("proposal-detail");
        document.getElementById("proposal-error").textContent = "";
        const result = await api(`/api/proposals/${proposalId}`);
        const item = currentProposal = result.data;
        panel.hidden = false;

        document.getElementById("proposal-title").textContent =
            `Phương án AI #${item.proposal_id}: ${item.action_label} (lần ${item.attempt}/${item.max_attempts})`;
        document.getElementById("proposal-info").replaceChildren(
            el("li", {}, "Trạng thái: ", proposalBadge(item.status)),
            el("li", {}, `Người nhờ AI: ${item.requested_by_name} lúc ${formatTime(item.requested_at)}`),
            el("li", {}, item.original_request_id ? `Thay cho yêu cầu #${item.original_request_id}` : "Từ yêu cầu bị Safety Check chặn (chưa tạo)"),
            el("li", {}, `Model: ${item.ai_model}`),
            item.feedback ? el("li", {}, `Ý kiến ADMIN cho lần này: ${item.feedback}`) : "",
            item.reviewed_by_name ? el("li", {}, `Xem xét: ${item.reviewed_by_name} ${formatTime(item.reviewed_at)} – ${item.review_comment || ""}`) : ""
        );
        document.getElementById("proposal-original").textContent = JSON.stringify(item.original_parameters, null, 2);
        const problems = document.getElementById("proposal-problems");
        problems.replaceChildren(...item.original_safety.items.filter((i) => i.level !== "INFO").map((i) => Admin.safetyItem(i)));
        document.getElementById("proposal-params").textContent = JSON.stringify(item.proposed_parameters, null, 2);
        document.getElementById("proposal-explanation").replaceChildren(Admin.proposalPlan(item));
        const safetyList = document.getElementById("proposal-safety");
        safetyList.replaceChildren(el("li", {}, `Safety Check phương án: ${Admin.levelLabel(item.proposal_safety.result)}`),
            ...item.proposal_safety.items.map((i) => Admin.safetyItem(i)));

        document.getElementById("proposal-history").replaceChildren(...item.history.map((h) => el("li", {},
            el("strong", {}, `Lần ${h.attempt}: ${h.proposed_parameters.cidr || ""} `), proposalBadge(h.status),
            h.review_comment ? ` – ${h.reviewed_by_name || ""}: ${h.review_comment}` : "")));

        const form = document.getElementById("proposal-form");
        const actions = document.getElementById("proposal-actions");
        actions.replaceChildren();
        form.hidden = true;

        if (isAdmin && item.status === "PROPOSED") {
            form.hidden = false;
            document.getElementById("proposal-comment").value = "";
            const codes = item.proposal_safety.items.filter((i) => i.level === "WARN").map((i) => i.code);
            renderProposalAck([...new Set([...codes, "SELF_APPROVAL"])]);
            const comment = () => document.getElementById("proposal-comment").value;
            const lastAttempt = item.attempt >= item.max_attempts;

            const accept = async (execute) => {
                if (!reviewReady("proposal-comment", "proposal-ack", document.getElementById("proposal-error"))) return;
                if (execute) {
                    const confirmed = await confirmAction({
                        title: "Duyệt và thực thi phương án trên AWS",
                        message: `Gọi AWS API thật để áp dụng phương án #${item.proposal_id} ` +
                            `(${cidrChange(item)}) tại ${item.account_id}/${item.region}. ` +
                            "Execution Engine sẽ kiểm tra lại Safety Check, thực thi bằng aws-remediation " +
                            "và chỉ báo thành công khi đọc lại AWS khớp.",
                        confirmLabel: "Duyệt và thực thi",
                        danger: true
                    });
                    if (!confirmed) return;
                }
                const data = await proposalAction(`/api/proposals/${item.proposal_id}/accept`, {
                    comment: comment(),
                    acknowledged_warnings: [...document.querySelectorAll(".proposal-ack:checked")].map((i) => i.value),
                    execute
                }, execute ? "Đang duyệt, thực thi trên AWS và xác minh..." : "Đang tạo và phê duyệt yêu cầu...");
                if (data) {
                    document.getElementById("proposal-detail").hidden = true;
                    await showDetail(data.request.request_id);
                    if (data.executed) Admin.watchAudit(document.getElementById("audit-live"), () => loadAlerts());
                }
            };

            actions.append(
                actionButton("Duyệt và thực thi trên AWS", "btn-primary", () => accept(true)),
                actionButton("Chỉ duyệt (thực thi sau)", "btn-secondary", () => accept(false)),
                el("button", {
                    type: "button", class: "btn-secondary", disabled: lastAttempt,
                    title: lastAttempt ? "Đã đề xuất đủ số lần; hãy tự sửa bằng tay." : "",
                    onclick: async () => {
                        const data = await proposalAction(`/api/proposals/${item.proposal_id}/retry`,
                            { reason: comment() }, "AI đang đề xuất phương án khác (thường 5–60 giây)...");
                        if (data) await showProposal(data.proposal_id);
                    }
                }, "Yêu cầu phương án khác"),
                actionButton("Tự sửa bằng tay", "btn-secondary", async () => {
                    const data = await proposalAction(`/api/proposals/${item.proposal_id}/manual`, { comment: comment() });
                    if (data) {
                        sessionStorage.setItem("prefillChange", JSON.stringify({
                            action_type: data.action_type,
                            parameters: data.original_parameters,
                            note: `Tự sửa thay cho phương án AI #${data.proposal_id}: `
                        }));
                        window.location.href = "/infrastructure";
                    }
                })
            );
        }

        if (item.result_request_id) {
            actions.append(actionButton(`Xem yêu cầu #${item.result_request_id}`, "btn-secondary",
                () => showDetail(item.result_request_id)));
        }

        panel.scrollIntoView({ behavior: "smooth" });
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

    function renderAckList(codes, keepTicks = false) {
        const container = document.getElementById("ack-list");
        const ticked = keepTicks && [...container.querySelectorAll(":checked")].map((i) => i.value);
        container.replaceChildren();
        for (const code of codes) {
            container.append(el("label", { class: "checkbox-label" },
                el("input", { type: "checkbox", class: "ack", value: code, checked: Boolean(ticked && ticked.includes(code)) }),
                `Tôi đã đọc và chấp nhận cảnh báo: ${Admin.safetyLabel(code)}`));
        }
    }

    function actionButton(label, cls, handler) {
        return el("button", { type: "button", class: cls, onclick: handler }, label);
    }

    async function runAction(url, body, successText) {
        const errorBox = document.getElementById("detail-error");
        errorBox.textContent = "";
        const buttons = document.querySelectorAll("#detail-actions button");
        buttons.forEach((b) => { b.disabled = true; });
        let response;
        try {
            response = await postJson(url, body);
        } catch (error) {
            errorBox.textContent = `Mất kết nối máy chủ: ${error.message}. Hãy tải lại trang để xem trạng thái thật.`;
            return;
        } finally {
            buttons.forEach((b) => { b.disabled = false; });
        }
        const { ok, result } = response;

        if (!ok) {
            errorBox.textContent = result.message || "Thao tác thất bại.";
            if (result.details && result.details.safety) renderSafety(result.details.safety);
            else if (result.details && result.details.items) renderSafety(result.details);
            if (result.details && result.details.missing) {
                const pending = new Set(result.details.missing);
                const existing = [...document.querySelectorAll(".ack")].map((i) => i.value);
                renderAckList([...new Set([...existing, ...pending])], true);
            }
            return;
        }

        toast(result.message || successText, ["FAILED", "VERIFICATION_FAILED"].includes(result.data.status) ? "error" : "success");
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

        renderNextStep(current.status);
        document.getElementById("detail-params-list").replaceChildren(...Admin.paramRows(current.parameters));
        document.getElementById("detail-params").textContent = JSON.stringify(current.parameters, null, 2);
        document.getElementById("detail-result").textContent = current.execution_result
            ? JSON.stringify(current.execution_result, null, 2) : "Chưa thực thi.";
        document.getElementById("detail-result-box").hidden = !current.execution_result;
        document.getElementById("detail-result-summary").textContent = {
            SUCCEEDED: "Đã thực thi. Đọc lại AWS khớp với yêu cầu.",
            FAILED: `Thất bại${current.error_code ? `: ${current.error_code}` : ""}.`,
            VERIFICATION_FAILED: "Đã gửi lệnh nhưng đọc lại AWS không khớp."
        }[current.status] || "Chưa thực thi.";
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
                actionButton("Phê duyệt", "btn-primary", () => reviewReady("review-comment", "ack", document.getElementById("detail-error")) && runAction(
                    `/api/changes/${current.request_id}/approve`,
                    {
                        comment: document.getElementById("review-comment").value,
                        acknowledged_warnings: [...document.querySelectorAll(".ack:checked")].map((i) => i.value)
                    },
                    "Đã phê duyệt.")),
                actionButton("Từ chối", "btn-danger", () => reviewReady("review-comment", null, document.getElementById("detail-error")) && runAction(
                    `/api/changes/${current.request_id}/reject`,
                    { comment: document.getElementById("review-comment").value },
                    "Đã từ chối."))
            );
        }

        if (canReview && AI_PROPOSAL_ACTIONS.includes(current.action_type)) {
            actions.append(actionButton("Nhờ AI đề xuất phương án", "btn-secondary", async () => {
                const errorBox = document.getElementById("detail-error");
                errorBox.textContent = "AI đang phân tích (thường 5–60 giây)...";
                const { ok, result } = await postJson(`/api/changes/${current.request_id}/propose`, {});
                errorBox.textContent = ok ? "" : (result.message || "AI chưa đề xuất được phương án.");
                if (ok) {
                    toast(result.message);
                    window.SidebarBadges?.refresh();
                    await loadProposals();
                    await showProposal(result.data.proposal_id);
                }
            }));
        }

        if (isAdmin && current.status === "APPROVED") {
            reviewForm.hidden = false;
            renderAckList([]);
            actions.append(actionButton("Từ chối (thu hồi phê duyệt)", "btn-danger", () => reviewReady("review-comment", null, document.getElementById("detail-error")) && runAction(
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
            document.getElementById("filter-status").scrollIntoView({ behavior: "smooth", block: "center" });
        });
        document.getElementById("filter-proposal").addEventListener("change", loadProposals);
        document.getElementById("close-proposal").addEventListener("click", () => {
            document.getElementById("proposal-detail").hidden = true;
        });
        if (!isAdmin) document.getElementById("filter-proposal").value = "";
        const listsLoaded = Promise.all([loadList(), loadAlerts(), loadProposals()]);
        listsLoaded.then(() => {
            if (window.location.hash === "#proposals") document.getElementById("proposals").scrollIntoView();
        });
        // Mở thẳng một yêu cầu từ trang khác: /changes#request-123
        const target = /^#request-(\d+)$/.exec(window.location.hash);
        if (target) {
            // Chờ danh sách vẽ xong rồi mới cuộn, nếu không khung chi tiết bị đẩy xuống.
            listsLoaded.then(() => showDetail(Number(target[1]))).catch((error) => {
                document.getElementById("changes-error").textContent = error.message;
            });
        }
        Admin.watchAudit(document.getElementById("audit-live"));

        // Gần thời gian thực: làm mới danh sách mỗi 20 giây khi tab đang hiển thị.
        setInterval(() => {
            if (!document.hidden) {
                loadList();
                loadAlerts();
                loadProposals();
            }
        }, 20000);
    });

})();
