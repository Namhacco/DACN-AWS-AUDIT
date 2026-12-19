/**
 * Xử lý tương tác trên trang Đăng nhập (/login).
 * Hỗ trợ bật/tắt hiển thị mật khẩu, chống submit form trùng lặp và
 * khôi phục trạng thái nút khi người dùng quay lại từ lịch sử trình duyệt (bfcache).
 */
"use strict";

document.addEventListener("DOMContentLoaded", function () {

    // Lấy các phần tử biểu mẫu đăng nhập
    const form = document.querySelector("form");
    const password = document.getElementById("password");
    const togglePassword = document.getElementById("toggle-password");
    const loginButton = document.querySelector(".login-button");

    // Cờ chống gửi yêu cầu đăng nhập nhiều lần liên tiếp
    let submitting = false;

    // ==========================================
    // HIEN / AN MAT KHAU
    // ==========================================

    if (password && togglePassword) {

        togglePassword.addEventListener("click", function () {

            const isHidden = password.type === "password";

            password.type = isHidden ? "text" : "password";

            togglePassword.textContent = isHidden ? "Ẩn" : "Hiện";

            togglePassword.setAttribute(
                "aria-pressed",
                String(isHidden)
            );

        });

    }

    // ==========================================
    // XU LY DANG NHAP
    // ==========================================

    if (form && loginButton) {

        form.addEventListener("submit", function (event) {

            if (submitting) {

                event.preventDefault();

                return;

            }

            submitting = true;

            loginButton.disabled = true;

            loginButton.textContent = "Đang đăng nhập...";

        });

        // Khoi phuc nut khi quay lai trang

        window.addEventListener("pageshow", function () {

            submitting = false;

            loginButton.disabled = false;

            loginButton.textContent = "Đăng nhập";

            if (password && togglePassword) {

                password.type = "password";

                togglePassword.textContent = "Hiện";

                togglePassword.setAttribute(
                    "aria-pressed",
                    "false"
                );

            }

        });

    }

});