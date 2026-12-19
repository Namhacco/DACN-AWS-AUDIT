/**
 * Ảnh đại diện của người đang đăng nhập: hiển thị ở menu trái, thanh trên và trang hồ sơ.
 * Không có ảnh (204) thì giữ chữ cái đầu. Dùng data URL vì CSP chỉ cho img-src 'self' data:.
 */
"use strict";

window.AvatarUI = (() => {

    function paint(dataUrl) {
        document.querySelectorAll("[data-avatar-self]").forEach((box) => {
            let img = box.querySelector("img.avatar-img");
            if (!dataUrl) {
                if (img) img.remove();
                box.classList.remove("has-image");
                return;
            }
            if (!img) {
                img = document.createElement("img");
                img.className = "avatar-img";
                img.alt = "";
                box.prepend(img);
            }
            img.src = dataUrl;
            box.classList.add("has-image");
        });
    }

    async function load() {
        const box = document.querySelector("[data-avatar-self][data-user-id]");
        const userId = box && box.dataset.userId;
        if (!userId) return;
        try {
            const response = await fetch(`/api/avatar/${encodeURIComponent(userId)}`, {
                credentials: "same-origin"
            });
            if (response.status !== 200) {
                paint(null);
                return;
            }
            const blob = await response.blob();
            const reader = new FileReader();
            reader.onload = () => paint(reader.result);
            reader.readAsDataURL(blob);
        } catch (error) {
            console.error("Avatar error:", error);
        }
    }

    // Chip người dùng ở góc phải thanh trên (giống mạng xã hội), bấm để vào hồ sơ.
    function addTopbarChip() {
        const topbar = document.querySelector(".topbar");
        const source = document.querySelector(".sidebar-account");
        const profileLink = document.querySelector('.menu a[href$="/profile"]');
        if (!topbar || !source || topbar.querySelector(".topbar-user")) return;

        const name = (source.querySelector(".account-info strong") || {}).textContent || "";
        const chip = document.createElement(profileLink ? "a" : "span");
        chip.className = "topbar-user";
        if (profileLink) {
            chip.href = profileLink.getAttribute("href");
            chip.title = "Hồ sơ cá nhân";
        }
        const avatar = source.querySelector(".account-avatar").cloneNode(true);
        avatar.className = "avatar topbar-avatar";
        avatar.removeAttribute("data-user-id");
        const label = document.createElement("span");
        label.className = "topbar-user-name";
        label.textContent = name.trim().split(/\s+/).slice(-1)[0] || "";
        chip.append(avatar, label);
        topbar.append(chip);
    }

    document.addEventListener("DOMContentLoaded", () => {
        addTopbarChip();
        load();
    });

    return { paint, load };
})();
