/**
 * Trang Nhat ky hoat dong (ADMIN): loc, phan trang, kiem tra chuoi hash.
 */
"use strict";

document.addEventListener("DOMContentLoaded", () => {

    const { api, el, formatTime, toast, renderPagination, setLoading } = Admin;

    const $ = id => document.getElementById(id);

    const activity = { page: 1, filters: {} };
    const logins = { page: 1, filters: {} };

    function detailsText(raw) {

        if (!raw) return "";

        try {
            return JSON.stringify(JSON.parse(raw));
        } catch {
            return raw;
        }
    }

    async function loadActivity(page = activity.page) {

        activity.page = page;

        const params = new URLSearchParams({ page: String(page), page_size: "25", ...activity.filters });

        setLoading($("activity-body"), 7);
        $("activity-error").textContent = "";

        try {

            const { data } = await api(`/api/admin/activity?${params}`);

            $("activity-body").replaceChildren(...(data.items.length
                ? data.items.map(item => el("tr", {},
                    el("td", {}, formatTime(item.time_utc)),
                    el("td", {}, item.username || "(ẩn danh)", item.role ? el("div", { class: "note" }, item.role) : null),
                    el("td", {}, el("code", {}, item.action)),
                    el("td", {}, `${item.method || ""} ${item.path || ""}`),
                    el("td", {}, el("span", {
                        class: `status-badge ${item.status_code >= 400 ? "badge-danger" : "badge-success"}`
                    }, item.status_code ?? "--")),
                    el("td", {}, item.ip_address || ""),
                    el("td", { class: "details-cell" }, detailsText(item.details))
                ))
                : [el("tr", {}, el("td", { colspan: 7, class: "empty-state" }, "Không có bản ghi."))]));

            renderPagination($("activity-pagination"), data, loadActivity);

            $("activity-status").textContent = `${data.total} bản ghi hoạt động`;

        } catch (error) {
            setLoading($("activity-body"), 7, "Không thể tải dữ liệu.");
            $("activity-error").textContent = error.message;
        }
    }

    async function loadLogins(page = logins.page) {

        logins.page = page;

        const params = new URLSearchParams({ page: String(page), page_size: "25", ...logins.filters });

        setLoading($("login-body"), 6);
        $("login-error").textContent = "";

        try {

            const { data } = await api(`/api/admin/logins?${params}`);

            $("login-body").replaceChildren(...(data.items.length
                ? data.items.map(item => el("tr", {},
                    el("td", {}, formatTime(item.time_utc)),
                    el("td", {}, item.username),
                    el("td", {}, el("span", {
                        class: `status-badge ${item.success ? "badge-success" : "badge-danger"}`
                    }, item.success ? "Thành công" : "Thất bại")),
                    el("td", {}, item.reason || ""),
                    el("td", {}, item.ip_address),
                    el("td", { class: "details-cell" }, item.user_agent || "")
                ))
                : [el("tr", {}, el("td", { colspan: 6, class: "empty-state" }, "Không có bản ghi."))]));

            renderPagination($("login-pagination"), data, loadLogins);

        } catch (error) {
            setLoading($("login-body"), 6, "Không thể tải dữ liệu.");
            $("login-error").textContent = error.message;
        }
    }

    async function loadUsersFilter() {

        try {

            const { data } = await api("/api/admin/users?page_size=100");

            $("activity-user").append(...data.users.map(user =>
                el("option", { value: user.user_id }, `${user.username} (${user.role})`)));

        } catch (error) {
            toast(error.message, "error");
        }
    }

    $("activity-filters").addEventListener("submit", event => {

        event.preventDefault();

        activity.filters = {};

        if ($("activity-user").value) activity.filters.user_id = $("activity-user").value;
        if ($("activity-action").value.trim()) activity.filters.action = $("activity-action").value.trim();
        if ($("activity-from").value) activity.filters.date_from = $("activity-from").value;
        if ($("activity-to").value) activity.filters.date_to = $("activity-to").value;

        loadActivity(1);
    });

    $("login-filters").addEventListener("submit", event => {

        event.preventDefault();

        logins.filters = {};

        if ($("login-username").value.trim()) logins.filters.username = $("login-username").value.trim();
        if ($("login-result").value) logins.filters.result = $("login-result").value;

        loadLogins(1);
    });

    $("verify-chain").addEventListener("click", async () => {

        const button = $("verify-chain");
        const result = $("chain-result");

        button.disabled = true;
        result.textContent = "Đang kiểm tra...";

        try {

            const { data } = await api("/api/admin/activity/verify");

            result.replaceChildren(
                el("span", {
                    class: `status-badge ${data.integrity === "PASS" ? "badge-success" : "badge-danger"}`
                }, data.integrity),
                " ",
                data.integrity === "PASS"
                    ? `Đã kiểm chứng ${data.verified_rows} bản ghi, chuỗi hash toàn vẹn.`
                    : `Chuỗi hash bị phá vỡ tại bản ghi #${data.first_broken_id} `
                      + `(sau ${data.verified_rows} bản ghi hợp lệ). Có dấu hiệu chỉnh sửa trái phép.`
            );

        } catch (error) {
            result.textContent = error.message;
        } finally {
            button.disabled = false;
        }
    });

    function switchTab(active) {

        const isActivity = active === "activity";

        $("tab-activity").classList.toggle("active", isActivity);
        $("tab-logins").classList.toggle("active", !isActivity);
        $("tab-activity").setAttribute("aria-selected", String(isActivity));
        $("tab-logins").setAttribute("aria-selected", String(!isActivity));
        $("panel-activity").hidden = !isActivity;
        $("panel-logins").hidden = isActivity;

        if (!isActivity && !$("login-body").children.length) {
            loadLogins(1);
        }
    }

    $("tab-activity").addEventListener("click", () => switchTab("activity"));
    $("tab-logins").addEventListener("click", () => switchTab("logins"));

    loadUsersFilter();
    loadActivity(1);
});
