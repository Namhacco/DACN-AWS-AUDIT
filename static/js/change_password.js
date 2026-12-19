/**
 * Xử lý biểu mẫu Đổi mật khẩu tài khoản trên trang Cài đặt (/settings).
 * Kiểm tra điều kiện mật khẩu phía client, gửi yêu cầu POST kèm CSRF token
 * và chuyển hướng về trang đăng nhập khi đổi mật khẩu thành công.
 */
"use strict";

document.addEventListener("DOMContentLoaded", () => {

    // Thu thập các phần tử điều khiển trong form đổi mật khẩu
    const form = document.getElementById(
        "change-password-form"
    );

    const currentPassword = document.getElementById(
        "current-password"
    );

    const newPassword = document.getElementById(
        "new-password"
    );

    const confirmPassword = document.getElementById(
        "confirm-password"
    );

    const csrfToken = document.getElementById(
        "password-csrf-token"
    );

    const showPassword = document.getElementById(
        "show-change-password"
    );

    const button = document.getElementById(
        "change-password-button"
    );

    const message = document.getElementById(
        "password-change-message"
    );

    if (!form) {
        return;
    }

    // Cờ chống gửi biểu mẫu trùng lặp khi đang xử lý API
    let submitting = false;

    /**
     * Hiển thị thông báo kết quả hoặc lỗi bên dưới form.
     * @param {string} text - Nội dung thông báo.
     * @param {string} type - Tên class CSS ("success", "error" hoặc rỗng).
     */
    function showMessage(text, type) {

        message.textContent = text;
        message.className = type;
    }

    // Hien thi hoac an mat khau

    showPassword.addEventListener("change", () => {

        const type = showPassword.checked
            ? "text"
            : "password";

        currentPassword.type = type;
        newPassword.type = type;
        confirmPassword.type = type;
    });

    // Xu ly doi mat khau

    form.addEventListener("submit", async (event) => {

        event.preventDefault();

        if (submitting) {
            return;
        }

        showMessage("", "");

        // Kiểm tra ràng buộc mật khẩu mới tối thiểu 12 ký tự
        if (newPassword.value.length < 12) {

            showMessage(
                "Mật khẩu mới phải có ít nhất 12 ký tự.",
                "error"
            );

            return;
        }

        // Đảm bảo mật khẩu xác nhận trùng khớp
        if (
            newPassword.value !== confirmPassword.value
        ) {

            showMessage(
                "Mật khẩu xác nhận không khớp.",
                "error"
            );

            return;
        }

        // Không cho phép đặt lại mật khẩu giống mật khẩu hiện tại
        if (
            currentPassword.value === newPassword.value
        ) {

            showMessage(
                "Mật khẩu mới phải khác mật khẩu hiện tại.",
                "error"
            );

            return;
        }

        submitting = true;
        button.disabled = true;
        button.textContent = "Đang xử lý...";

        let success = false;

        try {

            // Gửi yêu cầu đổi mật khẩu kèm cookie session và CSRF token
            const response = await fetch(
                "/api/auth/change-password",
                {
                    method: "POST",

                    credentials: "same-origin",

                    headers: {
                        "Content-Type": "application/json"
                    },

                    body: JSON.stringify({

                        current_password:
                            currentPassword.value,

                        new_password:
                            newPassword.value,

                        confirm_password:
                            confirmPassword.value,

                        csrf_token:
                            csrfToken.value
                    })
                }
            );

            // Nếu phiên đăng nhập hết hạn, chuyển về trang login
            if (response.status === 401) {

                window.location.replace("/login");

                return;
            }

            const result = await response.json();

            if (
                !response.ok ||
                result.status !== "SUCCESS"
            ) {

                throw new Error(
                    result.message ||
                    "Không thể đổi mật khẩu."
                );
            }

            success = true;

            // Đặt lại form và ẩn lại các ô mật khẩu sau khi thành công
            form.reset();

            currentPassword.type = "password";
            newPassword.type = "password";
            confirmPassword.type = "password";

            showMessage(
                "Đổi mật khẩu thành công. Đang chuyển về trang đăng nhập...",
                "success"
            );

            // Đợi 1.5 giây để người dùng đọc thông báo rồi chuyển về /login
            setTimeout(() => {

                window.location.replace("/login");

            }, 1500);

        } catch (error) {

            showMessage(
                error.message ||
                "Không thể kết nối đến hệ thống.",
                "error"
            );

        } finally {

            // Chỉ mở khóa lại nút nếu đổi mật khẩu chưa thành công
            if (!success) {

                submitting = false;
                button.disabled = false;
                button.textContent = "Đổi mật khẩu";
            }
        }
    });

    // Mở khóa nút đổi mật khẩu sau khi script đã gắn listener sẵn sàng
    button.disabled = false;
});