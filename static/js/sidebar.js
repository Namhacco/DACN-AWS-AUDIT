/**
 * Huy hieu (badge) dem so tren menu Sidebar:
 * - Canh bao bao mat: so canh bao chua xac nhan (/api/alerts -> new_count).
 * - Trung tam phe duyet / Yeu cau thay doi: so yeu cau dang cho nguoi dung xu ly
 *   (/api/changes/count -> count). ADMIN: cho phe duyet; nhan vien: da duyet, cho thuc thi.
 * Tu cap nhat moi 30 giay va khi cua so trinh duyet duoc focus lai.
 */
"use strict";

document.addEventListener("DOMContentLoaded", () => {

    const BADGES = [
        {
            href: "/alerts",
            url: "/api/alerts",
            read: data => data?.new_count,
            label: (count) => `Cảnh báo bảo mật: ${count} chưa xác nhận`,
            title: (count) => `${count} cảnh báo chưa xác nhận`
        },
        {
            href: "/changes",
            url: "/api/changes/count",
            read: data => data?.count,
            label: (count) => `Yêu cầu thay đổi: ${count} đang chờ bạn xử lý`,
            title: (count) => `${count} yêu cầu đang chờ bạn xử lý`
        }
    ];

    const items = BADGES
        .map(spec => ({ spec, link: document.querySelector(`.menu a[href="${spec.href}"]`) }))
        .filter(item => item.link);

    items.forEach(item => {
        item.badge = document.createElement("span");
        item.badge.className = "alert-badge";
        item.badge.hidden = true;
        item.link.appendChild(item.badge);
        item.loading = false;
    });

    async function update(item) {

        // Chong goi API chong cheo khi request truoc chua xong.
        if (item.loading) {
            return;
        }

        item.loading = true;

        try {

            const response = await fetch(item.spec.url, { cache: "no-store" });
            const result = await response.json();

            if (!response.ok || result.status !== "SUCCESS") {
                throw new Error("Không thể tải số thông báo.");
            }

            const count = item.spec.read(result.data);

            if (!Number.isInteger(count) || count < 0) {
                throw new Error("Số thông báo không hợp lệ.");
            }

            // Gioi han "99+" de khong vo bo cuc badge.
            item.badge.textContent = count > 99 ? "99+" : String(count);
            item.badge.title = item.spec.title(count);
            item.badge.hidden = count === 0;
            item.link.setAttribute("aria-label", item.spec.label(count));

        } catch (error) {

            // Loi thi an badge, khong hien so cu sai lech.
            item.badge.hidden = true;
            item.link.removeAttribute("aria-label");
            console.error("Sidebar badge error:", item.spec.url, error);

        } finally {
            item.loading = false;
        }
    }

    const updateAll = () => items.forEach(update);

    updateAll();

    // Tab an thi khong hoi server; quay lai tab thi cap nhat ngay.
    setInterval(() => {
        if (!document.hidden) {
            updateAll();
        }
    }, 30000);

    window.addEventListener("focus", updateAll);

    // Menu dai hon man hinh: luon cuon toi muc dang mo.
    document.querySelector(".menu a.active")?.scrollIntoView({ block: "nearest" });

    // Che do demo dang bat thi nhac ADMIN tren trang tao va duyet thay doi.
    if (document.querySelector(".sidebar-admin")
        && ["/changes", "/infrastructure"].includes(window.location.pathname)) {

        fetch("/api/settings/safety-mode", { cache: "no-store" })
            .then(response => response.json())
            .then(result => {

                if (result.status !== "SUCCESS" || !result.data.active) {
                    return;
                }

                const banner = document.createElement("p");
                const link = document.createElement("a");
                banner.className = "demo-banner";
                banner.setAttribute("role", "status");
                link.href = "/settings#muc-demo";
                link.textContent = "Tắt trong Cài đặt";
                banner.append("Chế độ demo đang bật: rule mở ra Internet chỉ bị cảnh báo, không bị chặn. ", link);
                document.querySelector(".content")?.prepend(banner);
            })
            .catch(error => console.error("Safety mode banner error:", error));
    }

    // Trang khac (duyet yeu cau, xac nhan canh bao) goi de cap nhat badge ngay.
    window.SidebarBadges = { refresh: updateAll };
});
