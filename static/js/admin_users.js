/**
 * Trang Quan ly nguoi dung & phan quyen (ADMIN).
 * Moi thao tac goi API that; giao dien chi cap nhat sau khi server tra SUCCESS.
 */
"use strict";

document.addEventListener("DOMContentLoaded", () => {

    const { api, el, formatTime, toast, confirmAction, renderPagination, setLoading } = Admin;

    const $ = id => document.getElementById(id);

    const state = {
        page: 1,
        pageSize: 20,
        filters: {},
        catalog: [],
        accounts: [],
        selected: null
    };

    const ROLE_LABELS = { ADMIN: "ADMIN", EMPLOYEE: "EMPLOYEE" };

    // ---------------- LIST ----------------

    async function loadUsers(page = state.page) {

        state.page = page;

        const params = new URLSearchParams({
            page: String(page),
            page_size: String(state.pageSize),
            ...state.filters
        });

        setLoading($("users-body"), 6);
        $("users-error").textContent = "";

        try {

            const { data } = await api(`/api/admin/users?${params}`);

            if (!data.users.length) {
                setLoading($("users-body"), 6, "Không có tài khoản phù hợp.");
            } else {
                $("users-body").replaceChildren(...data.users.map(userRow));
            }

            renderPagination($("users-pagination"), data, loadUsers);

            $("users-status").textContent = `${data.total} tài khoản`;

        } catch (error) {

            setLoading($("users-body"), 6, "Không thể tải dữ liệu.");
            $("users-error").textContent = error.message;
            $("users-status").textContent = "Lỗi tải dữ liệu";
        }
    }

    function roleBadge(role) {
        return el("span", { class: `status-badge ${role === "ADMIN" ? "badge-admin" : "badge-employee"}` },
            ROLE_LABELS[role] || role);
    }

    function statusBadge(user) {

        if (!user.is_active) {
            return el("span", { class: "status-badge badge-danger" }, "Vô hiệu hóa");
        }

        if (user.must_change_password) {
            return el("span", { class: "status-badge badge-warning" }, "Chờ đổi mật khẩu");
        }

        return el("span", { class: "status-badge badge-success" }, "Hoạt động");
    }

    function userRow(user) {

        return el("tr", {},
            el("td", {}, el("strong", {}, user.username)),
            el("td", {}, user.full_name),
            el("td", {}, roleBadge(user.role)),
            el("td", {}, statusBadge(user)),
            el("td", {}, formatTime(user.last_login_at)),
            el("td", {},
                el("button", {
                    type: "button",
                    class: "detail-button",
                    onclick: () => openDetail(user.user_id)
                }, "Chi tiết")
            )
        );
    }

    $("user-filters").addEventListener("submit", event => {

        event.preventDefault();

        state.filters = {};

        const q = $("filter-q").value.trim();
        if (q) state.filters.q = q;
        if ($("filter-role").value) state.filters.role = $("filter-role").value;
        if ($("filter-status").value) state.filters.status = $("filter-status").value;

        loadUsers(1);
    });

    // ---------------- CATALOG ----------------

    async function loadCatalog() {

        const { data } = await api("/api/admin/permissions/catalog");

        state.catalog = data.permissions;
        state.accounts = data.aws_accounts;

        renderPermissionPicker(data.permissions);

        $("grant-account").replaceChildren(
            el("option", { value: "" }, "Mọi account"),
            ...data.aws_accounts.map(a =>
                el("option", { value: a.account_id }, `${a.name} – ${a.account_id}`))
        );

        updateScopeInputs();
    }

    const CATEGORY_LABELS = {
        MONITORING: "Giám sát",
        AUDIT: "Kiểm toán",
        AI: "AI",
        AWS_READ: "Xem tài nguyên AWS",
        AWS_WRITE: "Thay đổi hạ tầng AWS"
    };

    function renderPermissionPicker(permissions) {

        const groups = new Map();

        permissions.forEach(p => {
            if (!groups.has(p.category)) groups.set(p.category, []);
            groups.get(p.category).push(p);
        });

        $("grant-codes").replaceChildren(...[...groups].map(([category, items]) =>
            el("div", { class: "perm-group" },
                el("strong", {}, CATEGORY_LABELS[category] || category),
                ...items.map(p => el("label", { class: "perm-option", title: p.code },
                    el("input", { type: "checkbox", value: p.code, name: "grant-code" }),
                    el("span", {}, p.name)
                ))
            )
        ));
    }

    function selectedCodes() {
        return [...document.querySelectorAll("#grant-codes input:checked")].map(i => i.value);
    }

    function updateScopeInputs() {

        const codes = selectedCodes();
        const chosen = state.catalog.filter(p => codes.includes(p.code));
        const scoped = chosen.length > 0 && chosen.every(p => p.supports_scope);

        document.querySelectorAll("#grant-form [data-scope]").forEach(input => {
            input.disabled = !scoped;
            if (!scoped) input.value = "";
        });

        $("grant-count").textContent = codes.length
            ? `Đã chọn ${codes.length} quyền`
            : "Chưa chọn quyền nào";

        $("grant-scope-note").textContent = !chosen.length
            ? "Tích một hoặc nhiều quyền để cấp cùng lúc."
            : scoped
                ? "Các quyền đã chọn hỗ trợ giới hạn theo Account / Region / Resource / Action."
                : "Có quyền áp dụng toàn hệ thống trong danh sách, nên không giới hạn phạm vi được. "
                  + "Muốn giới hạn phạm vi, chỉ chọn các quyền xem/thay đổi tài nguyên AWS.";
    }

    function setAllCodes(checked) {
        document.querySelectorAll("#grant-codes input").forEach(i => { i.checked = checked; });
        updateScopeInputs();
    }

    $("grant-codes").addEventListener("change", updateScopeInputs);
    $("grant-select-all").addEventListener("click", () => setAllCodes(true));
    $("grant-select-none").addEventListener("click", () => setAllCodes(false));

    // ---------------- DETAIL ----------------

    async function openDetail(userId) {

        try {

            const { data } = await api(`/api/admin/users/${userId}`);

            state.selected = data.user;

            renderDetail(data);

            $("user-detail").hidden = false;
            $("user-detail").scrollIntoView({ behavior: "smooth" });

        } catch (error) {
            toast(error.message, "error");
        }
    }

    function renderDetail(data) {

        const user = data.user;

        $("detail-title").textContent = `Chi tiết tài khoản: ${user.username}`;
        $("edit-username").value = user.username;
        $("edit-full-name").value = user.full_name;
        $("edit-role").value = user.role;
        $("edit-active").checked = user.is_active;

        $("edit-meta").textContent =
            `Tạo lúc ${formatTime(user.created_at)} · Cập nhật ${formatTime(user.updated_at)}`
            + (user.must_change_password ? " · Đang chờ đổi mật khẩu tạm" : "");

        $("effective-note").textContent = user.role === "ADMIN"
            ? "ADMIN có toàn bộ quyền của hệ thống."
            : "Tổng hợp từ quyền mặc định EMPLOYEE và quyền riêng.";

        $("effective-permissions").replaceChildren(
            ...(data.effective_permissions.length
                ? data.effective_permissions.map(p => el("li", { title: p.code }, p.name))
                : [el("li", { class: "empty-state" }, "Không có quyền nào.")])
        );

        $("grant-section").hidden = user.role !== "EMPLOYEE";

        $("grants-body").replaceChildren(
            ...(data.grants.length
                ? data.grants.map(grantRow)
                : [el("tr", {}, el("td", { colspan: 6, class: "empty-state" }, "Chưa có quyền riêng."))])
        );

        renderActivity("detail-logins", data.recent_logins, item => [
            item.success ? "Thành công" : (item.reason || "Thất bại"),
            `${formatTime(item.time_utc)} · IP ${item.ip_address}`,
            item.success ? "badge-success" : "badge-danger"
        ], "Chưa có lịch sử đăng nhập.");

        renderActivity("detail-activities", data.recent_activities, item => [
            item.action,
            `${formatTime(item.time_utc)} · ${item.method || ""} ${item.path || ""}`,
            item.status_code >= 400 ? "badge-danger" : "badge-success"
        ], "Chưa có hoạt động.");
    }

    function scopeText(grant) {

        const parts = [
            grant.account_id && `Account ${grant.account_id}`,
            grant.region && `Region ${grant.region}`,
            grant.resource_type && `Type ${grant.resource_type}`,
            grant.resource_id && `ID ${grant.resource_id}`,
            grant.action_type && `Action ${grant.action_type}`
        ].filter(Boolean);

        return parts.length ? parts.join(" · ") : "Toàn bộ";
    }

    function grantRow(grant) {

        return el("tr", {},
            el("td", { title: grant.code }, grant.name),
            el("td", {}, el("span", {
                class: `status-badge ${grant.effect === "ALLOW" ? "badge-success" : "badge-danger"}`
            }, grant.effect)),
            el("td", {}, scopeText(grant)),
            el("td", {}, `${grant.granted_by} · ${formatTime(grant.granted_at)}`),
            el("td", {}, grant.is_active
                ? "Hiệu lực"
                : `Đã thu hồi bởi ${grant.revoked_by} · ${formatTime(grant.revoked_at)}`),
            el("td", {}, grant.is_active
                ? el("button", {
                    type: "button",
                    class: "btn-danger btn-small",
                    onclick: () => revokeGrant(grant)
                }, "Thu hồi")
                : "")
        );
    }

    function renderActivity(containerId, items, toRow, emptyText) {

        const container = $(containerId);

        if (!items.length) {
            container.replaceChildren(el("div", { class: "empty-state" }, emptyText));
            return;
        }

        container.replaceChildren(...items.map(item => {
            const [title, meta, tone] = toRow(item);
            return el("div", { class: "activity-row" },
                el("span", { class: `status-badge ${tone}` }, title),
                el("span", { class: "activity-meta" }, meta));
        }));
    }

    $("close-detail").addEventListener("click", () => {
        $("user-detail").hidden = true;
        state.selected = null;
    });

    // ---------------- EDIT ----------------

    $("edit-user-form").addEventListener("submit", async event => {

        event.preventDefault();

        const user = state.selected;

        if (!user) return;

        const changes = {};
        const fullName = $("edit-full-name").value.trim();

        if (fullName !== user.full_name) changes.full_name = fullName;
        if ($("edit-role").value !== user.role) changes.role = $("edit-role").value;
        if ($("edit-active").checked !== user.is_active) changes.is_active = $("edit-active").checked;

        if (!Object.keys(changes).length) {
            toast("Không có thay đổi.", "info");
            return;
        }

        const warnings = [];

        if (changes.role) {
            warnings.push(
                `Đổi vai trò ${user.role} → ${changes.role}: mọi quyền riêng hiện tại sẽ bị thu hồi `
                + "và phiên đăng nhập của người dùng bị kết thúc."
            );
        }

        if (changes.is_active === false) {
            warnings.push("Vô hiệu hóa: người dùng mất quyền truy cập ngay lập tức.");
        }

        if (warnings.length) {

            const ok = await confirmAction({
                title: "Xác nhận thay đổi tài khoản",
                message: warnings.join(" "),
                confirmLabel: "Thực hiện",
                danger: true
            });

            if (!ok) return;
        }

        try {

            const result = await api(`/api/admin/users/${user.user_id}`, {
                method: "PATCH",
                body: changes
            });

            toast(result.message);

            await Promise.all([openDetail(user.user_id), loadUsers()]);

        } catch (error) {
            toast(error.message, "error");
        }
    });

    $("reset-password").addEventListener("click", async () => {

        const user = state.selected;

        if (!user) return;

        const ok = await confirmAction({
            title: "Đặt lại mật khẩu",
            message: `Tạo mật khẩu tạm mới cho "${user.username}"? Mật khẩu cũ và mọi phiên đăng nhập hiện tại sẽ mất hiệu lực.`,
            confirmLabel: "Đặt lại",
            danger: true
        });

        if (!ok) return;

        try {

            const { data, message } = await api(
                `/api/admin/users/${user.user_id}/reset-password`,
                { method: "POST", body: {} }
            );

            showPassword(user.username, data.temporary_password);
            toast(message);

            await Promise.all([openDetail(user.user_id), loadUsers()]);

        } catch (error) {
            toast(error.message, "error");
        }
    });

    // ---------------- GRANT / REVOKE ----------------

    $("grant-form").addEventListener("submit", async event => {

        event.preventDefault();

        const user = state.selected;

        if (!user) return;

        const codes = selectedCodes();

        if (!codes.length) {
            toast("Hãy tích ít nhất một quyền.", "error");
            return;
        }

        const body = {
            permission_codes: codes,
            effect: $("grant-effect").value,
            account_id: $("grant-account").value,
            region: $("grant-region").value.trim(),
            resource_type: $("grant-resource-type").value,
            resource_id: $("grant-resource-id").value.trim(),
            action_type: $("grant-action-type").value
        };

        const names = codes.map(code => {
            const permission = state.catalog.find(p => p.code === code);
            return permission ? permission.name : code;
        });

        const ok = await confirmAction({
            title: body.effect === "ALLOW" ? "Cấp quyền" : "Chặn quyền",
            message: `${body.effect === "ALLOW" ? "Cấp" : "Chặn"} ${codes.length} quyền cho ${user.username}: `
                + names.join(", ") + "?",
            confirmLabel: "Lưu quyền",
            danger: codes.some(code => code.startsWith("MANAGE_") || code === "EXECUTE_AI_REMEDIATION")
        });

        if (!ok) return;

        try {

            const result = await api(`/api/admin/users/${user.user_id}/permissions`, {
                method: "POST",
                body
            });

            toast(result.message);

            setAllCodes(false);

            await openDetail(user.user_id);

        } catch (error) {
            toast(error.message, "error");
        }
    });

    async function revokeGrant(grant) {

        const user = state.selected;

        const ok = await confirmAction({
            title: "Thu hồi quyền",
            message: `Thu hồi "${grant.name}" (${grant.effect}, ${scopeText(grant)}) của ${user.username}?`,
            confirmLabel: "Thu hồi",
            danger: true
        });

        if (!ok) return;

        try {

            const result = await api(
                `/api/admin/users/${user.user_id}/permissions/${grant.id}/revoke`,
                { method: "POST", body: {} }
            );

            toast(result.message);

            await openDetail(user.user_id);

        } catch (error) {
            toast(error.message, "error");
        }
    }

    // ---------------- CREATE ----------------

    const createDialog = $("create-user-dialog");

    $("open-create-user").addEventListener("click", () => {
        $("create-user-form").reset();
        $("confirm-admin-row").hidden = true;
        $("create-error").textContent = "";
        createDialog.showModal();
    });

    createDialog.querySelector("[data-close]").addEventListener("click", () => createDialog.close());

    $("create-role").addEventListener("change", () => {
        $("confirm-admin-row").hidden = $("create-role").value !== "ADMIN";
    });

    $("create-user-form").addEventListener("submit", async event => {

        event.preventDefault();

        const body = {
            username: $("create-username").value.trim(),
            full_name: $("create-full-name").value.trim(),
            role: $("create-role").value
        };

        if (body.role === "ADMIN") {

            if (!$("create-confirm-admin").checked) {
                $("create-error").textContent = "Cần xác nhận khi tạo tài khoản ADMIN.";
                return;
            }

            body.confirm_admin = true;
        }

        const submit = event.submitter;
        if (submit) submit.disabled = true;

        try {

            const { data } = await api("/api/admin/users", { method: "POST", body });

            createDialog.close();

            showPassword(data.username, data.temporary_password);

            await loadUsers(1);

        } catch (error) {
            $("create-error").textContent = error.message;
        } finally {
            if (submit) submit.disabled = false;
        }
    });

    // ---------------- TEMP PASSWORD ----------------

    const passwordDialog = $("password-dialog");

    function showPassword(username, password) {
        $("password-username").textContent = username;
        $("password-value").textContent = password;
        passwordDialog.showModal();
    }

    passwordDialog.addEventListener("close", () => {
        // Xoa mat khau khoi DOM ngay khi dong hop thoai.
        $("password-value").textContent = "";
    });

    $("copy-password").addEventListener("click", async () => {
        try {
            await navigator.clipboard.writeText($("password-value").textContent);
            toast("Đã sao chép mật khẩu tạm.");
        } catch {
            toast("Không thể sao chép, hãy chọn và sao chép thủ công.", "error");
        }
    });

    // ---------------- INIT ----------------

    loadCatalog().catch(error => toast(error.message, "error"));
    loadUsers(1);
});
