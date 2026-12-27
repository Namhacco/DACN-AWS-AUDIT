/**
 * Tien ich dung chung cho cac trang quan tri (Phase 2).
 * - api(): goi JSON API, chuan hoa loi (CSRF do csrf.js tu gan).
 * - el(): tao phan tu DOM an toan (chi textContent, khong innerHTML).
 * - toast(), confirmAction(), renderPagination(), formatTime().
 */
"use strict";

const Admin = (() => {

    async function api(url, options = {}) {

        const init = {
            cache: "no-store",
            credentials: "same-origin",
            ...options,
            headers: { ...(options.headers || {}) }
        };

        if (options.body !== undefined && typeof options.body !== "string") {
            init.body = JSON.stringify(options.body);
            init.headers["Content-Type"] = "application/json";
        }

        const response = await fetch(url, init);

        let result;

        try {
            result = await response.json();
        } catch {
            throw new Error(`Máy chủ trả về dữ liệu không hợp lệ (${response.status}).`);
        }

        if (!response.ok || result.status !== "SUCCESS") {
            throw new Error(result.message || `Yêu cầu thất bại (${response.status}).`);
        }

        return result;
    }

    function el(tag, attrs = {}, ...children) {

        const node = document.createElement(tag);

        for (const [key, value] of Object.entries(attrs)) {

            if (value === undefined || value === null || value === false) {
                continue;
            }

            if (key === "class") {
                node.className = value;
            } else if (key === "dataset") {
                Object.assign(node.dataset, value);
            } else if (key.startsWith("on") && typeof value === "function") {
                node.addEventListener(key.slice(2), value);
            } else if (value === true) {
                node.setAttribute(key, "");
            } else {
                node.setAttribute(key, String(value));
            }
        }

        for (const child of children.flat()) {
            if (child === null || child === undefined || child === false) {
                continue;
            }
            node.append(child instanceof Node ? child : document.createTextNode(String(child)));
        }

        return node;
    }

    function formatTime(value) {

        if (!value) {
            return "--";
        }

        const date = new Date(value);

        return Number.isNaN(date.getTime()) ? "--" : date.toLocaleString("vi-VN");
    }

    function toast(message, type = "success") {

        let host = document.getElementById("toast-host");

        if (!host) {
            host = el("div", { id: "toast-host", class: "toast-host", "aria-live": "polite" });
            document.body.append(host);
        }

        const item = el("div", { class: `toast toast-${type}`, role: type === "error" ? "alert" : "status" }, message);

        host.append(item);

        setTimeout(() => item.remove(), type === "error" ? 9000 : 5000);
    }

    /**
     * Hop thoai xac nhan cho hanh dong rui ro. Tra ve Promise<boolean>.
     */
    function confirmAction({ title, message, confirmLabel = "Xác nhận", danger = false }) {

        return new Promise(resolve => {

            const dialog = el("dialog", { class: "modal" },
                el("form", { method: "dialog", class: "modal-body" },
                    el("h3", {}, title),
                    el("p", { class: danger ? "risk-text" : "" }, message),
                    el("div", { class: "modal-actions" },
                        el("button", { value: "cancel", class: "btn-secondary" }, "Hủy"),
                        el("button", { value: "ok", class: danger ? "btn-danger" : "btn-primary" }, confirmLabel)
                    )
                )
            );

            dialog.addEventListener("close", () => {
                resolve(dialog.returnValue === "ok");
                dialog.remove();
            });

            document.body.append(dialog);
            dialog.showModal();
        });
    }

    function renderPagination(container, { page, page_size: size, total }, onChange) {

        const pages = Math.max(1, Math.ceil(total / size));

        container.replaceChildren(
            el("button", {
                class: "btn-secondary",
                disabled: page <= 1,
                onclick: () => onChange(page - 1)
            }, "‹ Trước"),
            el("span", { class: "pagination-info" }, `Trang ${page}/${pages} · ${total} bản ghi`),
            el("button", {
                class: "btn-secondary",
                disabled: page >= pages,
                onclick: () => onChange(page + 1)
            }, "Sau ›")
        );
    }

    function setLoading(tbody, columns, text = "Đang tải dữ liệu...") {
        tbody.replaceChildren(
            el("tr", {}, el("td", { colspan: columns, class: "empty-state" }, text))
        );
    }

    // ---------- Nhãn tiếng Việt cho Safety Check (chỉ hiển thị; mã gốc vẫn gửi về backend) ----------

    const SAFETY_LABELS = {
        // Chặn (BLOCK)
        WRONG_ACCOUNT: "Sai tài khoản AWS",
        WRONG_REGION: "Sai Region",
        RESOURCE_NOT_FOUND: "Không tìm thấy tài nguyên",
        CROSS_VPC: "Tài nguyên khác VPC",
        PUBLIC_ALL_TRAFFIC: "Mở toàn bộ lưu lượng ra Internet",
        PUBLIC_SENSITIVE_PORT: "Mở cổng nhạy cảm ra Internet",
        PUBLIC_WIDE_PORT_RANGE: "Mở dải cổng quá rộng ra Internet",
        DEFAULT_VPC: "VPC mặc định",
        DEFAULT_SECURITY_GROUP: "Security Group mặc định",
        MAIN_ROUTE_TABLE: "Route Table chính",
        LOCAL_ROUTE: "Route nội bộ (local)",
        ROUTE_EXISTS: "Route đã tồn tại",
        RULE_EXISTS: "Rule đã tồn tại",
        RULE_NOT_FOUND: "Không tìm thấy rule",
        NACL_RULE_EXISTS: "NACL rule đã tồn tại",
        NACL_RULE_NOT_FOUND: "Không tìm thấy NACL rule",
        NACL_PUBLIC_SENSITIVE: "NACL mở cổng nhạy cảm ra Internet",
        SUBNET_SIZE: "Kích thước subnet không hợp lệ",
        SUBNET_OUTSIDE_VPC: "Subnet nằm ngoài dải VPC",
        EGRESS_ALREADY_OPEN: "Outbound đang mở rộng sẵn",
        SUBNET_OVERLAP: "Subnet trùng dải với subnet khác",
        // Cảnh báo (WARN)
        STATE_UNVERIFIED: "Chưa xác minh được trạng thái AWS",
        HIGH_RISK: "Thay đổi rủi ro cao",
        COST: "Phát sinh chi phí",
        AI_SUGGESTED: "Do AI đề xuất",
        SELF_APPROVAL: "Tự phê duyệt",
        VPC_HAS_DEPENDENCIES: "VPC còn tài nguyên phụ thuộc",
        SG_IN_USE: "Security Group đang được sử dụng",
        SUBNET_IN_USE: "Subnet đang được sử dụng",
        PUBLIC_EXPOSURE: "Công khai ra Internet",
        PUBLIC_ICMP: "Mở ICMP ra Internet",
        UNUSABLE_CIDR: "Dải IP không dùng được",
        DEFAULT_ROUTE: "Route mặc định (0.0.0.0/0)",
        DEFAULT_NACL: "NACL mặc định",
        SERVICE_DISRUPTION: "Có thể gián đoạn dịch vụ",
        EIP_IN_USE: "Elastic IP đang được sử dụng",
        PUBLIC_SUBNET: "Subnet công khai"
    };

    const LEVEL_LABELS = {
        PASS: "Đạt", WARN: "Cảnh báo", BLOCK: "Bị chặn",
        CRITICAL: "Nghiêm trọng", HIGH: "Cao", WARNING: "Cảnh báo",
        MEDIUM: "Trung bình", LOW: "Thấp"
    };

    function safetyLabel(code) {
        return SAFETY_LABELS[code] || code;
    }

    function levelLabel(level) {
        return LEVEL_LABELS[level] || level;
    }

    /** Một dòng Safety Check: "[Cảnh báo] Tự phê duyệt: <nội dung>" (mã gốc ở tooltip). */
    function safetyItem(item) {
        return el("li", { title: item.code },
            `[${levelLabel(item.level)}] ${safetyLabel(item.code)}: ${item.message}`);
    }

    /**
     * Phương án khắc phục theo mẫu cố định: 3 mục do AI viết (đã qua luật PA-01..PA-12)
     * và 2 mục do hệ thống sinh từ tham số thật (Các bước thực hiện, Cách kiểm tra lại).
     */
    function proposalPlan(item) {
        const sections = item.sections || { solution: item.explanation || "" };
        const plan = item.plan || { steps: [], verification: [] };
        const block = (title, body, source) => el("div", { class: "plan-section" },
            el("h5", {}, title, el("span", { class: "plan-source" }, source)), body);
        const text = (value) => el("p", {}, value || "—");
        const list = (tag, items) => el(tag, {}, ...items.map((line) => el("li", {}, line)));
        return el("div", { class: "proposal-plan" },
            block("Nguyên nhân", text(sections.cause), "AI"),
            block("Phương án cụ thể", text(sections.solution), "AI"),
            block("Các bước thực hiện sau khi ADMIN duyệt", list("ol", plan.steps), "Hệ thống"),
            block("Ảnh hưởng cần lưu ý", text(sections.impact), "AI"),
            block("Cách kiểm tra lại sau khi thực thi", list("ul", plan.verification), "Hệ thống"));
    }

    // ---------- Hiển thị tham số thay đổi cho người đọc (dữ liệu gửi backend không đổi) ----------

    const PARAM_LABELS = {
        vpc_id: "VPC", subnet_id: "Subnet", group_id: "Security Group", route_table_id: "Route Table",
        network_acl_id: "Network ACL", internet_gateway_id: "Internet Gateway", nat_gateway_id: "NAT Gateway",
        allocation_id: "Elastic IP", network_interface_id: "Network Interface", association_id: "Liên kết",
        target_id: "Đích đến", resource_id: "Tài nguyên", availability_zone: "Availability Zone",
        protocol: "Giao thức", from_port: "Từ cổng", to_port: "Đến cổng", cidr: "Dải IP",
        destination_cidr: "Dải IP đích", description: "Mô tả", name: "Tên", group_name: "Tên nhóm",
        egress: "Chiều", rule_number: "Số thứ tự rule", rule_action: "Cho phép / chặn",
        attribute: "Thuộc tính", enabled: "Bật", key: "Khóa", value: "Giá trị"
    };

    function paramText(name, value) {
        if (name === "egress") return value === true || value === "true" ? "Đi ra (Outbound)" : "Đi vào (Inbound)";
        if (typeof value === "boolean") return value ? "Có" : "Không";
        if (name === "protocol" && String(value) === "-1") return "Tất cả giao thức và cổng";
        if (value === "0.0.0.0/0" || value === "::/0") return `${value} (toàn bộ Internet)`;
        return typeof value === "object" ? JSON.stringify(value) : String(value);
    }

    function paramRows(parameters) {
        const order = Object.keys(PARAM_LABELS);
        const rank = (name) => (order.includes(name) ? order.indexOf(name) : order.length);
        return Object.entries(parameters || {})
            .sort(([a], [b]) => rank(a) - rank(b))
            .filter(([, value]) => value !== null && value !== undefined && value !== "")
            .flatMap(([name, value]) => [el("dt", {}, PARAM_LABELS[name] || name), el("dd", {}, paramText(name, value))]);
    }

    /** Liên kết chỉ hiện khi menu của người dùng có trang đó (backend vẫn kiểm tra quyền). */
    function pageLink(href, label) {
        return document.querySelector(`.menu a[href="${href}"]`) ? el("a", { href }, label) : null;
    }

    // ---------- Theo dõi kiểm toán nền (kể cả kiểm toán lại tự động sau thay đổi AWS) ----------

    let auditTimer = null;
    let lastAuditStatus = null;

    /**
     * Hiển thị tiến độ kiểm toán vào phần tử `box`, tự hỏi lại mỗi 4 giây khi đang chạy.
     * onFinished(state) được gọi một lần khi phiên chuyển từ đang chạy sang kết thúc.
     */
    function watchAudit(box, onFinished) {
        if (!box) return;
        clearTimeout(auditTimer);

        const tick = async () => {
            let state;
            try {
                const response = await fetch("/api/audit/status", { credentials: "same-origin" });
                if (!response.ok) { box.hidden = true; return; }   // không có quyền xem
                state = (await response.json()).data;
            } catch (error) {
                auditTimer = setTimeout(tick, 8000);
                return;
            }

            const running = state.status === "RUNNING";
            const trigger = state.trigger ? ` (${state.trigger})` : "";
            const queued = state.pending_reaudit ? ` · Đang xếp hàng: ${state.pending_reaudit}` : "";

            if (running) {
                box.hidden = false;
                box.className = "audit-live audit-live-running";
                box.textContent = `⟳ Đang kiểm toán lại${trigger} – bước ${state.current_step}/${state.total_steps}: ` +
                    `${state.message} (${state.progress}%)${queued}`;
            } else if (state.status === "SUCCESS" && state.finished_at) {
                box.hidden = false;
                box.className = "audit-live audit-live-success";
                box.textContent = `✓ Kiểm toán gần nhất${trigger} hoàn tất lúc ${formatTime(state.finished_at)} – ` +
                    "các phát hiện và cảnh báo đã cập nhật. ";
                const link = pageLink("/findings", "Xem tại Kiểm toán bảo mật →");
                if (link) box.append(link);
            } else if (state.status === "FAILED") {
                box.hidden = false;
                box.className = "audit-live audit-live-failed";
                box.textContent = `✗ Kiểm toán gần nhất${trigger} thất bại: ${state.message}. ` +
                    "Danh sách phát hiện vẫn giữ kết quả của lần kiểm toán thành công trước đó.";
            } else {
                box.hidden = true;
            }

            if (lastAuditStatus === "RUNNING" && !running && typeof onFinished === "function") {
                onFinished(state);
            }
            lastAuditStatus = state.status;

            if (running || state.pending_reaudit) auditTimer = setTimeout(tick, 4000);
        };

        tick();
    }

    return { api, el, formatTime, toast, confirmAction, renderPagination, setLoading,
        safetyLabel, levelLabel, safetyItem, watchAudit, proposalPlan, paramRows, pageLink };

})();
