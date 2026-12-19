/**
 * Tai thong tin tai khoan hien tai tu /api/me va hien thi:
 * vai tro, quyen duoc cap, hoat dong gan day, lich su dang nhap.
 * Chi dung textContent de tranh XSS.
 */
"use strict";

(() => {

    const ACTION_LABELS = {
        LOGIN_SUCCESS: "Đăng nhập",
        LOGOUT: "Đăng xuất",
        PASSWORD_CHANGED: "Đổi mật khẩu",
        PASSWORD_CHANGE_FAILED: "Đổi mật khẩu thất bại",
        ACCESS_DENIED: "Bị từ chối truy cập",
        SESSION_REVOKED: "Phiên bị thu hồi",
        API_AUDIT_START_API: "Chạy kiểm toán AWS",
        API_ALERT_ACKNOWLEDGE_API: "Xác nhận cảnh báo",
        API_REAUDIT_COMPARE_API: "So sánh tái kiểm toán",
        API_REAUDIT_PDF_API: "Xuất PDF tái kiểm toán"
    };

    const ROLE_LABELS = {
        ADMIN: "Quản trị viên (ADMIN)",
        EMPLOYEE: "Nhân viên (EMPLOYEE)"
    };

    function byId(id) {
        return document.getElementById(id);
    }

    function setText(id, value) {
        const element = byId(id);
        if (element) {
            element.textContent = value;
        }
    }

    function formatTime(value) {
        const date = new Date(value);
        return Number.isNaN(date.getTime())
            ? "--"
            : date.toLocaleString("vi-VN");
    }

    function renderEmpty(container, text) {
        const empty = document.createElement("div");
        empty.className = "empty-state";
        empty.textContent = text;
        container.replaceChildren(empty);
    }

    function renderRows(containerId, items, emptyText, toRow) {

        const container = byId(containerId);

        if (!container) {
            return;
        }

        if (!items.length) {
            renderEmpty(container, emptyText);
            return;
        }

        container.replaceChildren(...items.map(item => {

            const [title, meta, tone] = toRow(item);

            const row = document.createElement("div");
            row.className = "activity-row";

            const badge = document.createElement("span");
            badge.className = `status-badge ${tone}`;
            badge.textContent = title;

            const info = document.createElement("span");
            info.className = "activity-meta";
            info.textContent = meta;

            row.append(badge, info);

            return row;
        }));
    }

    function renderFeatures(features) {

        const list = byId("account-features");

        if (!list) {
            return;
        }

        if (!features.length) {
            const item = document.createElement("li");
            item.className = "empty-state";
            item.textContent = "Chưa được cấp quyền chức năng nào.";
            list.replaceChildren(item);
            return;
        }

        list.replaceChildren(...features.map(feature => {
            const item = document.createElement("li");
            item.textContent = feature;
            return item;
        }));
    }

    async function loadAccount() {

        try {

            const response = await fetch("/api/me", { cache: "no-store" });

            const result = await response.json();

            if (!response.ok || result.status !== "SUCCESS") {
                throw new Error(
                    result.message || "Không thể tải thông tin tài khoản."
                );
            }

            const data = result.data;

            setText("account-full-name", data.full_name);
            setText("account-username", data.username);
            setText("account-role", ROLE_LABELS[data.role] || data.role);

            renderFeatures(data.features || []);

            renderRows(
                "account-activities",
                data.recent_activities || [],
                "Chưa có hoạt động nào được ghi nhận.",
                item => [
                    ACTION_LABELS[item.action] || item.action,
                    `${formatTime(item.time_utc)} · ${item.method || ""} ${item.path || ""}`,
                    item.status_code >= 400 ? "badge-danger" : "badge-success"
                ]
            );

            renderRows(
                "account-logins",
                data.recent_logins || [],
                "Chưa có lịch sử đăng nhập.",
                item => [
                    item.success ? "Thành công" : "Thất bại",
                    `${formatTime(item.time_utc)} · IP ${item.ip_address}`,
                    item.success ? "badge-success" : "badge-danger"
                ]
            );

            setText("account-status", "Đã tải thông tin tài khoản");

        } catch (error) {

            console.error(error);

            setText("account-error", error.message);
            setText("account-status", "Lỗi tải dữ liệu");
        }
    }

    document.addEventListener("DOMContentLoaded", loadAccount);

})();
