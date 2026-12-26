/**
 * Khoi "Quan tri he thong" tren Admin Dashboard: so lieu tu /api/admin/overview.
 */
"use strict";

document.addEventListener("DOMContentLoaded", async () => {

    const { api, el, formatTime } = Admin;

    // Nhãn dễ đọc; mã gốc vẫn xem được khi rê chuột và ở Nhật ký hoạt động.
    const ACTION_LABELS = {
        LOGIN_SUCCESS: "Đăng nhập", LOGIN_FAILED: "Đăng nhập thất bại", LOGOUT: "Đăng xuất",
        PASSWORD_CHANGED: "Đổi mật khẩu", ACCESS_DENIED: "Bị từ chối truy cập",
        SAFETY_DEMO_MODE_ON: "Bật chế độ demo", SAFETY_DEMO_MODE_OFF: "Tắt chế độ demo",
        "CHANGE.CREATE": "Tạo yêu cầu", "CHANGE.APPROVE": "Phê duyệt yêu cầu", "CHANGE.REJECT": "Từ chối yêu cầu",
        "CHANGE.CANCEL": "Hủy yêu cầu", "CHANGE.EXECUTE": "Thực thi trên AWS", "CHANGE.RESULT": "Kết quả thực thi",
        "PROPOSAL.CREATE": "AI đề xuất phương án", "PROPOSAL.ACCEPT": "Duyệt phương án AI",
        "PROPOSAL.REJECT": "Yêu cầu phương án khác", "PROPOSAL.MANUAL": "Tự sửa bằng tay",
        "API_CHANGES.CREATE_API": "Gửi yêu cầu", "API_CHANGES.FROM_FINDING_API": "Gửi yêu cầu sửa phát hiện",
        "API_CHANGES.APPROVE_API": "Gửi phê duyệt", "API_CHANGES.EXECUTE_API": "Gửi lệnh thực thi",
        API_AUDIT_START_API: "Chạy kiểm toán AWS", API_ALERT_ACKNOWLEDGE_API: "Xác nhận cảnh báo"
    };

    const $ = id => document.getElementById(id);

    try {

        const { data } = await api("/api/admin/overview");

        $("ov-users").textContent = `${data.users.active}/${data.users.total}`;
        $("ov-users-detail").textContent =
            `${data.users.admins} ADMIN · ${data.users.employees} EMPLOYEE`
            + (data.users.pending_password_change
                ? ` · ${data.users.pending_password_change} chờ đổi mật khẩu`
                : "");

        $("ov-aws").textContent = `${data.aws.accounts} / ${data.aws.regions}`;
        $("ov-aws-detail").textContent = data.aws.latest_run_id
            ? `Lần kiểm toán gần nhất: ${data.aws.vpcs} VPC, ${data.aws.security_groups} Security Group`
            : "Chưa có dữ liệu kiểm toán";

        $("ov-alerts").textContent = data.open_alerts;
        $("ov-alerts").classList.toggle("critical", data.open_alerts > 0);

        $("ov-login-fail").textContent = data.logins_24h.failure;
        $("ov-login-fail").classList.toggle("critical", data.logins_24h.failure > 0);
        $("ov-login-detail").textContent = `${data.logins_24h.success} lần thành công`;

        const runs = [...data.audit_timeline].reverse();

        $("ov-timeline").replaceChildren(...(runs.length
            ? runs.map(run => el("tr", {},
                el("td", {}, formatTime(run.saved_at)),
                el("td", {}, `${run.account_id} / ${run.region}`),
                el("td", {}, run.vpcs),
                el("td", {}, run.security_groups),
                el("td", {}, run.total_findings),
                el("td", { class: run.critical ? "risk-text" : "" }, run.critical),
                el("td", {}, run.high)
            ))
            : [el("tr", {}, el("td", { colspan: 7, class: "empty-state" }, "Chưa có lần kiểm toán nào."))]));

        $("ov-activity").replaceChildren(...(data.recent_activity.length
            ? data.recent_activity.map(item => el("div", { class: "activity-row" },
                el("span", {
                    class: `status-badge ${item.status_code >= 400 ? "badge-danger" : "badge-success"}`,
                    title: item.action
                }, ACTION_LABELS[item.action] || item.action),
                el("span", { class: "activity-meta" },
                    `${item.username || "(ẩn danh)"} · ${formatTime(item.time_utc)}`)))
            : [el("div", { class: "empty-state" }, "Chưa có hoạt động nào.")]));

    } catch (error) {

        $("ov-error").textContent = error.message;
    }
});
