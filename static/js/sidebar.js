/**
 * Quản lý huy hiệu (badge) đếm số cảnh báo bảo mật chưa xác nhận trên thanh điều hướng Sidebar.
 * Tự động thăm dò /api/alerts mỗi 30 giây và khi cửa sổ trình duyệt nhận lại tiêu điểm (focus).
 */
"use strict";

document.addEventListener("DOMContentLoaded", () => {

    // Tìm liên kết tới trang Cảnh báo bảo mật trong menu sidebar
    const alertLink = document.querySelector(
        '.menu a[href="/alerts"]'
    );

    if (!alertLink) {
        return;
    }

    // Tạo phần tử badge hiển thị số lượng cảnh báo mới
    const badge = document.createElement("span");

    badge.className = "alert-badge";
    badge.hidden = true;

    alertLink.appendChild(badge);

    // Cờ chống gọi API đồng thời khi request trước chưa hoàn tất
    let loading = false;

    /**
     * Tải số cảnh báo trạng thái NEW từ /api/alerts và cập nhật badge hiển thị.
     */
    async function updateAlertBadge() {

        if (loading) {
            return;
        }

        loading = true;

        try {

            const response = await fetch("/api/alerts", {
                cache: "no-store"
            });

            const result = await response.json();

            if (
                !response.ok ||
                result.status !== "SUCCESS"
            ) {
                throw new Error(
                    "Không thể tải số cảnh báo."
                );
            }

            const count = result.data?.new_count;

            if (
                !Number.isInteger(count) ||
                count < 0
            ) {
                throw new Error(
                    "Số cảnh báo không hợp lệ."
                );
            }

            // Giới hạn hiển thị tối đa "99+" để tránh vỡ bố cục badge
            badge.textContent = count > 99
                ? "99+"
                : String(count);

            badge.title =
                `${count} cảnh báo chưa xác nhận`;

            badge.hidden = count === 0;

            alertLink.setAttribute(
                "aria-label",
                `Cảnh báo bảo mật: ${count} chưa xác nhận`
            );

        } catch (error) {

            // Ẩn badge nếu gặp lỗi tải dữ liệu để tránh hiển thị số liệu cũ sai lệch
            badge.hidden = true;

            alertLink.removeAttribute("aria-label");

            console.error(
                "Alert badge error:",
                error
            );

        } finally {

            loading = false;
        }
    }

    // Cập nhật ngay khi tải trang, định kỳ mỗi 30 giây và khi quay lại tab
    updateAlertBadge();

    setInterval(updateAlertBadge, 30000);

    window.addEventListener(
        "focus",
        updateAlertBadge
    );

});