
/**
 * Quản lý trang Tài nguyên AWS (/resources).
 * Tải snapshot tài nguyên mạng (VPC và Security Group) đã kiểm chứng từ /api/resources,
 * hỗ trợ tìm kiếm/lọc Security Group theo VPC và xem chi tiết Inbound/Outbound rules.
 */

let resourceData = null;


/**
 * Gán nội dung văn bản cho phần tử DOM theo ID.
 * @param {string} id - ID phần tử DOM.
 * @param {*} value - Giá trị cần hiển thị.
 */
function setText(id, value) {
    document.getElementById(id).textContent = value;
}


/**
 * Tạo và thêm một hàng `<tr>` vào bảng đích.
 * @param {HTMLElement} table - Phần tử tbody.
 * @param {Array<*>} values - Giá trị các cột.
 * @returns {HTMLTableRowElement}
 */
function addRow(table, values) {

    const row = document.createElement("tr");

    values.forEach(value => {

        const cell = document.createElement("td");

        cell.textContent = value ?? "--";

        row.appendChild(cell);

    });

    table.appendChild(row);

    return row;
}


/**
 * Lấy giá trị thẻ Name từ danh sách Tags của VPC.
 * @param {Object} vpc - Đối tượng VPC từ AWS.
 * @returns {string} Tên VPC hoặc "Không có tên".
 */
function getVpcName(vpc) {

    const tag = (vpc.Tags || []).find(
        item => item.Key === "Name"
    );

    return tag ? tag.Value : "Không có tên";
}


/**
 * Render danh sách VPC ra bảng #vpc-table và cập nhật dropdown lọc #vpc-filter.
 */
function renderVpcs() {

    const table = document.getElementById("vpc-table");
    const filter = document.getElementById("vpc-filter");

    table.replaceChildren();

    filter.replaceChildren(
        new Option("Tất cả VPC", "")
    );

    resourceData.vpcs.forEach(vpc => {

        addRow(table, [
            getVpcName(vpc),
            vpc.VpcId,
            vpc.CidrBlock,
            vpc.State,
            vpc.IsDefault ? "Có" : "Không"
        ]);

        filter.add(
            new Option(
                getVpcName(vpc) + " - " + vpc.VpcId,
                vpc.VpcId
            )
        );

    });
}


/**
 * Lọc danh sách Security Group theo từ khóa và VPC đã chọn, sau đó render bảng #sg-table.
 */
function renderSecurityGroups() {

    const table = document.getElementById("sg-table");

    const search = document.getElementById(
        "sg-search"
    ).value.trim().toLowerCase();

    const vpcId = document.getElementById(
        "vpc-filter"
    ).value;

    table.replaceChildren();

    const groups = resourceData.security_groups.filter(
        sg => {

            const matchesSearch =
                sg.GroupName.toLowerCase().includes(search)
                || sg.GroupId.toLowerCase().includes(search);

            const matchesVpc =
                !vpcId || sg.VpcId === vpcId;

            return matchesSearch && matchesVpc;
        }
    );

    if (groups.length === 0) {

        const row = addRow(
            table,
            ["Không tìm thấy Security Group."]
        );

        row.cells[0].colSpan = 6;

        return;
    }

    groups.forEach(sg => {

        const row = addRow(table, [
            sg.GroupName,
            sg.GroupId,
            sg.VpcId,
            (sg.IpPermissions || []).length,
            (sg.IpPermissionsEgress || []).length
        ]);

        const cell = document.createElement("td");
        const button = document.createElement("button");

        button.textContent = "Xem chi tiết";
        button.className = "detail-button";

        button.addEventListener("click", () => {
            showSecurityGroup(sg);
        });

        cell.appendChild(button);
        row.appendChild(cell);

    });
}


/**
 * Định dạng tên giao thức mạng (chuyển "-1" thành "Tất cả giao thức").
 * @param {Object} rule - Quy tắc Security Group.
 * @returns {string}
 */
function formatProtocol(rule) {

    if (rule.IpProtocol === "-1") {
        return "Tất cả giao thức";
    }

    return rule.IpProtocol;
}


/**
 * Định dạng phạm vi cổng hoặc cặp Type/Code đối với giao thức ICMP/ICMPv6.
 * @param {Object} rule - Quy tắc Security Group.
 * @returns {string}
 */
function formatPorts(rule) {

    const protocol = String(rule.IpProtocol);

    if (protocol === "-1") {
        return "Tất cả";
    }

    if (["icmp", "icmpv6", "1", "58"].includes(protocol)) {

        return "Type: " + (rule.FromPort ?? "--")
            + ", Code: " + (rule.ToPort ?? "--");
    }

    if (rule.FromPort == null || rule.ToPort == null) {
        return "Không áp dụng";
    }

    if (rule.FromPort === rule.ToPort) {
        return String(rule.FromPort);
    }

    return rule.FromPort + " - " + rule.ToPort;
}


/**
 * Tổng hợp các nguồn/đích (IPv4 CIDR, IPv6 CIDR, Security Group, Prefix List) của một rule.
 * @param {Object} rule - Quy tắc Security Group.
 * @returns {string}
 */
function getRuleTargets(rule) {

    const targets = [];

    (rule.IpRanges || []).forEach(item => {
        targets.push(item.CidrIp);
    });

    (rule.Ipv6Ranges || []).forEach(item => {
        targets.push(item.CidrIpv6);
    });

    (rule.UserIdGroupPairs || []).forEach(item => {
        targets.push(
            "Security Group: " + (item.GroupId || "--")
        );
    });

    (rule.PrefixListIds || []).forEach(item => {
        targets.push(
            "Prefix List: " + item.PrefixListId
        );
    });

    return targets.length
        ? targets.join(", ")
        : "Không có dữ liệu nguồn/đích";
}


/**
 * Render danh sách quy tắc Inbound hoặc Outbound vào bảng chi tiết.
 * @param {string} tableId - ID phần tử tbody.
 * @param {Array<Object>} rules - Danh sách quy tắc.
 */
function renderRules(tableId, rules) {

    const table = document.getElementById(tableId);

    table.replaceChildren();

    if (!rules.length) {

        const row = addRow(
            table,
            ["Không có quy tắc."]
        );

        row.cells[0].colSpan = 3;

        return;
    }

    rules.forEach(rule => {

        addRow(table, [
            formatProtocol(rule),
            formatPorts(rule),
            getRuleTargets(rule)
        ]);

    });
}


/**
 * Hiển thị khung chi tiết Inbound/Outbound rules cho một Security Group được chọn.
 * @param {Object} sg - Đối tượng Security Group.
 */
function showSecurityGroup(sg) {

    setText(
        "sg-detail-title",
        sg.GroupName + " - " + sg.GroupId
    );

    setText("sg-description", sg.Description || "");

    renderRules(
        "inbound-table",
        sg.IpPermissions || []
    );

    renderRules(
        "outbound-table",
        sg.IpPermissionsEgress || []
    );

    const panel = document.getElementById(
        "sg-detail-panel"
    );

    panel.hidden = false;

    panel.scrollIntoView({
        behavior: "smooth",
        block: "start"
    });
}


/**
 * Xác thực và hiển thị phiên bản Audit Engine, AI Validator và Ground Truth của snapshot tài nguyên.
 * @param {Object} data - Dữ liệu trả về từ /api/resources.
 */
function renderResourceVersions(data) {

    const engine = data.audit_engine_version;

    const validator = data.ai_validator_version;

    // Backend da doi chieu cap phien ban voi Algorithm Registry (verify_version_metadata);
    // frontend chi kiem tra du lieu co mat, khong giu danh sach phien ban rieng.
    if (!engine || !validator) {

        throw new Error(
            "Snapshot tài nguyên thiếu thông tin phiên bản Audit Engine / AI Validator."
        );
    }

    setText("audit-engine-version", engine);

    setText("ai-validator-version", validator);

    setText(
        "audit-ground-truth-version",
        engine
    );

    setText(
        "ai-ground-truth-version",
        String(validator).startsWith("3.") ? "3.0" : "2.0"
    );
}


/**
 * Tải dữ liệu tài nguyên AWS từ /api/resources, kiểm tra tính toàn vẹn PASS
 * và render bảng VPC cùng bảng Security Group.
 */
async function loadResources() {

    try {

        const response = await fetch("/api/resources", {
            cache: "no-store"
        });

        const result = await response.json();

        if (!response.ok || result.status !== "SUCCESS") {
            throw new Error(
                result.message || "Không thể tải dữ liệu."
            );
        }

        resourceData = result.data;

        if (
            !resourceData ||
            resourceData.integrity !== "PASS"
        ) {

            throw new Error(
                "Resource snapshot integrity check failed."
            );
        }

        renderResourceVersions(resourceData);

        setText("region", resourceData.region);
        setText("run-id", resourceData.run_id);
        setText("integrity", resourceData.integrity);

        setText(
            "collected-at",
            new Date(
                resourceData.collected_at
            ).toLocaleString("vi-VN")
        );

        setText("vpc-count", resourceData.total_vpcs);

        setText(
            "sg-count",
            resourceData.total_security_groups
        );

        renderVpcs();
        renderSecurityGroups();

        document.getElementById(
            "sg-search"
        ).addEventListener(
            "input",
            renderSecurityGroups
        );

        document.getElementById(
            "vpc-filter"
        ).addEventListener(
            "change",
            renderSecurityGroups
        );

        setText(
            "resource-status",
            "Đã tải tài nguyên AWS"
        );

    } catch (error) {

        resourceData = null;

        [
            "region",
            "run-id",
            "integrity",
            "collected-at",
            "vpc-count",
            "sg-count",
            "audit-engine-version",
            "ai-validator-version",
            "audit-ground-truth-version",
            "ai-ground-truth-version"
        ].forEach(id => setText(id, "--"));

        [
            "vpc-table",
            "sg-table",
            "inbound-table",
            "outbound-table"
        ].forEach(id => {
            document.getElementById(id).replaceChildren();
        });

        document.getElementById(
            "sg-detail-panel"
        ).hidden = true;

        setText("resource-status", "Lỗi tải dữ liệu");
        setText("resource-error", error.message);

        document.getElementById(
            "resource-status"
        ).style.color = "#dc2626";

    }
}


document.addEventListener(
    "DOMContentLoaded",
    loadResources
);
