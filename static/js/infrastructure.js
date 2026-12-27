/**
 * Trang Hạ tầng AWS: Live Inventory (READ ONLY) + form tạo yêu cầu thay đổi.
 * Mọi dữ liệu hiển thị bằng textContent (Admin.el), không dùng innerHTML.
 */
"use strict";

(() => {

    const { api, el, toast } = Admin;

    const COLUMNS = {
        vpcs: [["id", "VPC ID"], ["name", "Tên"], ["cidr", "CIDR"], ["state", "Trạng thái"], ["is_default", "Default"]],
        subnets: [["id", "Subnet ID"], ["name", "Tên"], ["vpc_id", "VPC"], ["cidr", "CIDR"], ["az", "AZ"], ["map_public_ip", "Public IP"]],
        route_tables: [["id", "Route Table"], ["vpc_id", "VPC"], ["main", "Main"], ["subnets", "Subnets"], ["routes", "Routes"]],
        security_groups: [["id", "Group ID"], ["name", "Tên"], ["vpc_id", "VPC"], ["inbound", "Inbound"], ["outbound", "Outbound"]],
        security_group_rules: [["id", "Rule ID"], ["group_id", "Group"], ["egress", "Chiều"], ["protocol", "Giao thức"], ["from_port", "Từ"], ["to_port", "Đến"], ["cidr", "CIDR"]],
        network_acls: [["id", "NACL"], ["vpc_id", "VPC"], ["is_default", "Default"], ["subnets", "Subnets"], ["entries", "Rules"]],
        internet_gateways: [["id", "IGW"], ["name", "Tên"], ["attachments", "Attach"]],
        nat_gateways: [["id", "NAT"], ["vpc_id", "VPC"], ["subnet_id", "Subnet"], ["state", "Trạng thái"], ["public_ips", "Public IP"]],
        elastic_ips: [["id", "Allocation"], ["public_ip", "Public IP"], ["network_interface_id", "ENI"], ["association_id", "Association"]],
        network_interfaces: [["id", "ENI"], ["vpc_id", "VPC"], ["subnet_id", "Subnet"], ["status", "Trạng thái"], ["private_ip", "IP riêng"], ["public_ip", "IP công khai"]]
    };

    let inventory = null;
    let currentType = "vpcs";
    let catalog = [];

    function display(value) {
        if (value === null || value === undefined || value === "") return "--";
        if (typeof value === "boolean") return value ? "Có" : "Không";
        if (Array.isArray(value)) {
            if (!value.length) return "--";
            if (typeof value[0] === "object") return `${value.length} mục`;
            return value.join(", ");
        }
        return String(value);
    }

    /** Ô trong bảng: rule Security Group đọc được ngay, không phải đoán "Có/Không" hay "-1". */
    function cellText(type, key, row) {
        if (type === "security_group_rules") {
            if (key === "egress") return row.egress ? "Đi ra" : "Đi vào";
            if (String(row.protocol) === "-1" && ["protocol", "from_port", "to_port"].includes(key)) return "Tất cả";
        }
        return display(row[key]);
    }

    function renderTabs() {
        const tabs = document.getElementById("type-tabs");
        tabs.replaceChildren();

        // Thứ tự theo cấu trúc mạng: VPC -> Subnet -> Route -> SG -> NACL -> Gateway -> IP.
        const ordered = Object.keys(COLUMNS).filter((t) => inventory.resources[t])
            .concat(Object.keys(inventory.resources).filter((t) => !COLUMNS[t]));

        for (const type of ordered) {
            const item = inventory.resources[type];
            const label = item.status === "OK"
                ? `${item.label} (${item.count})`
                : `${item.label} (${item.status === "ACCESS_DENIED" ? "thiếu quyền" : "lỗi"})`;

            tabs.append(el("button", {
                type: "button",
                class: type === currentType ? "btn-primary" : "btn-secondary",
                role: "tab",
                "aria-selected": type === currentType ? "true" : "false",
                onclick: () => { currentType = type; renderTabs(); renderTable(); }
            }, label));
        }
    }

    function renderTable() {
        const item = inventory.resources[currentType];
        const columns = COLUMNS[currentType];
        const head = document.getElementById("inventory-head");
        const body = document.getElementById("inventory-body");

        const selectable = canSelect(currentType);
        head.replaceChildren(el("tr", {},
            columns.map(([, label]) => el("th", {}, label)),
            selectable ? el("th", {}, "") : null));
        body.replaceChildren();

        if (item.status !== "OK") {
            body.append(el("tr", {}, el("td", { colspan: columns.length + (selectable ? 1 : 0) },
                item.status === "ACCESS_DENIED"
                    ? `Audit identity chưa được cấp quyền đọc loại tài nguyên này (${item.error_code}). Không hiển thị là "0 tài nguyên".`
                    : `Lỗi khi đọc từ AWS (${item.error_code}).`)));
            return;
        }

        if (!item.items.length) {
            body.append(el("tr", {}, el("td", { colspan: columns.length + (selectable ? 1 : 0) }, "Không có tài nguyên.")));
            return;
        }

        const query = document.getElementById("inventory-search").value.trim().toLowerCase();
        const rows = item.items.filter((row) => !query ||
            [row.name, row.description, ...columns.map(([key]) => cellText(currentType, key, row))]
                .join(" ").toLowerCase().includes(query));

        if (!rows.length) {
            body.append(el("tr", {}, el("td", { colspan: columns.length + (selectable ? 1 : 0) },
                `Không có dòng nào khớp "${query}" trong mục ${item.label}.`)));
        }

        for (const row of rows) {
            body.append(el("tr", { class: row.id === selectedId ? "row-selected" : null },
                columns.map(([key]) => el("td", {}, cellText(currentType, key, row))),
                selectable ? el("td", {}, el("button", {
                    type: "button", class: "btn-secondary btn-small",
                    title: currentType === "security_group_rules"
                        ? "Mở form với rule này điền sẵn; chưa thu hồi ngay"
                        : "Điền tài nguyên này vào form Tạo yêu cầu thay đổi",
                    onclick: () => selectResource(currentType, row)
                }, currentType === "security_group_rules" ? "Thu hồi" : "Chọn")) : null));
        }
    }

    // ---------- Nút "Chọn" trên bảng: điền tài nguyên vào form ----------

    // Loại tài nguyên -> tên ô tham số trong form.
    const TYPE_FIELD = {
        vpcs: "vpc_id", subnets: "subnet_id", route_tables: "route_table_id",
        security_groups: "group_id", security_group_rules: "group_id",
        network_acls: "network_acl_id", internet_gateways: "internet_gateway_id",
        nat_gateways: "nat_gateway_id", elastic_ips: "allocation_id",
        network_interfaces: "network_interface_id"
    };

    let selectedId = null;
    let replacedRule = null;        // rule cũ sẽ thu hồi khi sửa rule từ trang Kiểm toán bảo mật

    function hasField(action, name) {
        return action.fields.some((f) => f.name === name);
    }

    function canSelect(type) {
        if (!catalog.length) return false;
        if (type === "security_group_rules") {
            return catalog.some((a) => a.code === "SG_REVOKE_INGRESS" || a.code === "SG_REVOKE_EGRESS");
        }
        const field = TYPE_FIELD[type];
        return catalog.some((a) => hasField(a, field) || hasField(a, "resource_id"));
    }

    /** Hành động phù hợp nhất: giữ hành động hiện tại nếu nó dùng loại tài nguyên này. */
    function pickAction(type, row) {
        const current = catalog.find((a) => a.code === document.getElementById("action-type").value);
        if (type === "security_group_rules") {
            const code = row.egress ? "SG_REVOKE_EGRESS" : "SG_REVOKE_INGRESS";
            return catalog.find((a) => a.code === code) || null;
        }
        const field = TYPE_FIELD[type];
        if (current && hasField(current, field)) return current;
        return catalog.find((a) => a.resource_field === field)
            || catalog.find((a) => hasField(a, field))
            || catalog.find((a) => hasField(a, "resource_id"))
            || null;
    }

    function selectResource(type, row) {
        const action = pickAction(type, row);
        if (!action) {
            toast("Bạn chưa được cấp quyền thay đổi loại tài nguyên này.", "error");
            return;
        }

        const select = document.getElementById("action-type");
        const changed = select.value !== action.code;
        setReplacedRule(null);
        select.value = action.code;
        if (changed) resetActionFields();

        const field = hasField(action, TYPE_FIELD[type]) ? TYPE_FIELD[type] : "resource_id";
        const value = type === "security_group_rules" ? row.group_id : row.id;
        const node = document.getElementById(`field-${field}`);
        if (node) {
            node.value = value;
            renderActionFields();               // cập nhật các ô phụ thuộc (lọc theo VPC, danh sách rule...)
        }

        // Rule SG: chọn sẵn đúng rule trong ô "Chọn rule đang có trên AWS".
        if (type === "security_group_rules") {
            const picker = document.getElementById("picker-existing");
            if (picker) {
                picker.value = row.id;
                picker.dispatchEvent(new Event("change"));
            }
        }

        selectedId = row.id;
        renderTable();
        document.getElementById("change-form").scrollIntoView({ behavior: "smooth", block: "start" });
        toast(`Đã chọn ${value} cho hành động "${action.label}".` +
            (changed ? " (đã tự đổi hành động cho phù hợp – có thể chọn hành động khác)" : ""));
    }

    async function loadInventory() {
        const status = document.getElementById("inventory-status");
        status.textContent = "Đang đọc dữ liệu từ AWS...";

        try {
            const result = await api("/api/infrastructure/inventory");
            inventory = result.data;

            document.getElementById("inventory-identity").textContent =
                `Account ${inventory.account_id} · Region ${inventory.region} · Identity ${inventory.identity_arn} · ` +
                `Thu thập lúc ${Admin.formatTime(inventory.collection_completed_at)}`;

            document.getElementById("inventory-missing").textContent = inventory.missing_permissions.length
                ? `Inventory CHƯA đầy đủ – thiếu quyền: ${inventory.missing_permissions.join(", ")}.`
                : "";

            status.textContent = inventory.complete ? "Đầy đủ" : "Thiếu một phần (xem cảnh báo)";
            renderTabs();
            renderTable();
            if (catalog.length) renderActionFields();
        } catch (error) {
            status.textContent = "Lỗi";
            document.getElementById("inventory-missing").textContent = error.message;
        }
    }

    // ---------- Ô chọn từ Live Inventory ----------
    // Chỉ là trợ giúp nhập liệu: backend vẫn kiểm tra lại toàn bộ tham số và Safety Check.

    const KIND_SOURCE = {
        vpc_id: ["vpcs"], subnet_id: ["subnets"], route_table_id: ["route_tables"],
        group_id: ["security_groups"], network_acl_id: ["network_acls"],
        internet_gateway_id: ["internet_gateways"], nat_gateway_id: ["nat_gateways"],
        allocation_id: ["elastic_ips"], network_interface_id: ["network_interfaces"],
        route_target_id: ["internet_gateways", "nat_gateways", "network_interfaces"],
        resource_id: ["vpcs", "subnets", "route_tables", "security_groups", "network_acls",
            "internet_gateways", "nat_gateways", "elastic_ips", "network_interfaces"]
    };

    function items(type) {
        const res = inventory && inventory.resources[type];
        return res && res.status === "OK" ? res.items : null;
    }

    function findItem(id) {
        if (!inventory || !id) return null;
        for (const res of Object.values(inventory.resources)) {
            const hit = (res.items || []).find((x) => x.id === id);
            if (hit) return hit;
        }
        return null;
    }

    function vpcOf(item) {
        if (!item) return null;
        if (item.vpc_id) return item.vpc_id;
        const att = (item.attachments || [])[0];
        return att ? att.vpc_id : null;
    }

    function optionLabel(item) {
        const parts = [item.id];
        if (item.name) parts.push(item.name);
        if (item.cidr) parts.push(item.cidr);
        if (item.public_ip) parts.push(item.public_ip);
        if (item.is_default) parts.push("default");
        if (item.main) parts.push("main");
        if (item.az) parts.push(item.az);
        return parts.join(" · ");
    }

    function value(name) {
        const node = document.getElementById(`field-${name}`);
        return node ? node.value : "";
    }

    function setValue(name, val) {
        const node = document.getElementById(`field-${name}`);
        if (node) node.value = val === null || val === undefined ? "" : String(val);
    }

    /** VPC đang được chọn trong form: ô vpc_id, hoặc VPC của tài nguyên chính. */
    function scopeVpc(action) {
        if (action.resource_field && action.resource_field !== "vpc_id") {
            const vpc = vpcOf(findItem(value(action.resource_field)));
            if (vpc) return vpc;
        }
        return action.fields.some((f) => f.name === "vpc_id") ? value("vpc_id") || null : null;
    }

    /** Danh sách option cho một ô ID; null = không có dữ liệu inventory (dùng ô nhập tay). */
    function optionsFor(field, action) {
        if (field.kind === "az") {
            const subnets = items("subnets");
            if (!subnets) return null;
            return [...new Set(subnets.map((x) => x.az).filter(Boolean))].sort()
                .map((az) => ({ value: az, label: az }));
        }

        if (field.kind === "association_id") {
            const rt = findItem(value("route_table_id"));
            if (!items("route_tables")) return null;
            return ((rt && rt.associations) || []).filter((a) => !a.main && a.id)
                .map((a) => ({ value: a.id, label: `${a.id} · ${a.subnet_id || ""}` }));
        }

        const sources = KIND_SOURCE[field.kind];
        if (!sources) return undefined;               // không phải ô ID

        let list = [];
        for (const type of sources) {
            const rows = items(type);
            if (rows === null) return null;
            list = list.concat(rows.filter((x) => x.id));
        }

        // Lọc theo VPC cho các ô phụ (vd. Subnet khi gắn Route Table / NACL, target của route).
        const vpc = field.name !== action.resource_field && field.name !== "vpc_id" ? scopeVpc(action) : null;
        if (vpc && field.kind !== "resource_id" && field.kind !== "allocation_id") {
            list = list.filter((x) => {
                const v = vpcOf(x);
                return !v || v === vpc || field.kind === "internet_gateway_id";
            });
        }
        // IGW_ATTACH chỉ hiện IGW chưa gắn; IGW_DETACH chỉ hiện IGW đang gắn.
        if (field.kind === "internet_gateway_id" && action.code === "IGW_ATTACH") {
            list = list.filter((x) => !(x.attachments || []).length);
        }
        return list.map((x) => ({ value: x.id, label: optionLabel(x) }));
    }

    function selectInput(id, options, required) {
        const placeholder = options.length ? "-- Chọn --" : "-- Không có tài nguyên phù hợp --";
        return el("select", { id, required },
            el("option", { value: "" }, placeholder),
            options.map((o) => el("option", { value: o.value }, o.label)));
    }

    const PLACEHOLDERS = {
        cidr: "Ví dụ 203.0.113.5/32 (một máy) hoặc 0.0.0.0/0 (toàn bộ Internet)",
        cidr4: "Ví dụ 10.0.1.0/24",
        sg_text: "Chữ không dấu, AWS không nhận tiếng Việt có dấu"
    };

    // ---------- Gợi ý tại chỗ cho rule Security Group (chỉ hiển thị, backend vẫn kiểm tra) ----------

    const SG_ACTIONS = {
        SG_AUTHORIZE_INGRESS: ["Mở", "in"], SG_AUTHORIZE_EGRESS: ["Mở", "out"],
        SG_REVOKE_INGRESS: ["Đóng", "in"], SG_REVOKE_EGRESS: ["Đóng", "out"]
    };

    const SERVICES = [
        ["SSH", 22], ["RDP", 3389], ["MySQL", 3306], ["PostgreSQL", 5432],
        ["SQL Server", 1433], ["HTTP", 80], ["HTTPS", 443]
    ];

    /** Phân tích CIDR IPv4: null nếu sai định dạng. */
    function parseCidr4(text) {
        const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(text);
        if (!match) return null;
        const parts = match.slice(1).map(Number);
        if (parts.slice(0, 4).some((n) => n > 255) || parts[4] > 32) return null;
        const size = 2 ** (32 - parts[4]);
        const address = parts.slice(0, 4).reduce((sum, n) => sum * 256 + n, 0);
        const first = Math.floor(address / size) * size;
        const dotted = (n) => [24, 16, 8, 0].map((bit) => Math.floor(n / 2 ** bit) % 256).join(".");
        return { prefix: parts[4], size, exact: address === first, first: dotted(first), last: dotted(first + size - 1) };
    }

    /** Trả về [nội dung, có phải cảnh báo]. */
    function cidrHint(text) {
        if (!text) return ["", false];
        if (text === "0.0.0.0/0" || text === "::/0") return ["Toàn bộ Internet: bất kỳ ai cũng nằm trong dải này.", true];
        if (text.includes(":")) return ["", false];
        const cidr = parseCidr4(text);
        if (!cidr) return ["Chưa đúng định dạng. Cần dạng địa chỉ/số, ví dụ 203.0.113.5/32.", true];
        if (!cidr.exact) return [`Địa chỉ đầu dải chưa đúng, hệ thống sẽ từ chối. Dùng ${cidr.first}/${cidr.prefix}.`, true];
        const range = cidr.size === 1 ? "Chỉ một địa chỉ IP."
            : `Từ ${cidr.first} đến ${cidr.last} (${cidr.size.toLocaleString("vi-VN")} địa chỉ).`;
        if (text.startsWith("0.") && cidr.prefix >= 8) {
            return [`${range} Không máy nào dùng dải này nên rule không cho ai kết nối. ` +
                "IP cá nhân có dạng 203.0.113.5/32; toàn bộ Internet là 0.0.0.0/0.", true];
        }
        // Khớp MIN_PUBLIC_PREFIX ở backend: dải công khai rộng hơn /16 bị coi như mở ra Internet.
        const internal = /^(10|127)\./.test(text) || (/^172\.(1[6-9]|2\d|3[01])\./.test(text) && cidr.prefix >= 12);
        return cidr.prefix < 16 && !(internal && cidr.prefix >= 8)
            ? [`${range} Dải công khai quá rộng, hệ thống coi như mở ra Internet.`, true]
            : [range, false];
    }

    function selectedAction() {
        return catalog.find((a) => a.code === document.getElementById("action-type").value);
    }

    /** Cập nhật ô cổng, giải thích CIDR và câu tóm tắt theo giá trị đang nhập. */
    function syncForm() {
        const action = selectedAction();
        const summary = document.getElementById("change-summary");
        summary.hidden = true;
        renderReplaceCompare();
        if (!action) return;

        for (const field of action.fields) {
            const hint = document.getElementById(`hint-${field.name}`);
            if (!hint) continue;
            const [text, warn] = cidrHint(value(field.name).trim());
            hint.textContent = text;
            hint.classList.toggle("field-hint-warn", warn);
        }

        const sg = SG_ACTIONS[action.code];
        if (!sg) return;

        const allTraffic = value("protocol") === "-1";
        for (const name of ["from_port", "to_port"]) {
            const node = document.getElementById(`field-${name}`);
            if (allTraffic) node.value = "";
            node.closest("label").hidden = allTraffic;
        }

        const [verb, direction] = sg;
        const group = value("group_id");
        const cidr = value("cidr").trim();
        const from = value("from_port");
        const to = value("to_port") || from;
        const ports = allTraffic ? "mọi cổng" : from ? `${value("protocol")} ${from === to ? from : `${from}-${to}`}` : "";
        const place = cidr === "0.0.0.0/0" || cidr === "::/0" ? "toàn bộ Internet" : cidr;

        summary.textContent = group && ports && place
            ? (direction === "in"
                ? `Tóm tắt: ${verb} đường cho ${place} truy cập VÀO ${group}, ${ports}.`
                : `Tóm tắt: ${verb} đường cho ${group} đi RA ${place}, ${ports}.`)
            : (direction === "in"
                ? "Inbound là chiều bên ngoài truy cập VÀO máy chủ, ví dụ cho người khác kết nối MySQL hoặc RDP."
                : "Outbound là chiều máy chủ đi RA ngoài. Muốn mở cổng để bên ngoài truy cập vào, hãy chọn hành động Inbound.");
        summary.hidden = false;
    }

    /** Ô "Điền nhanh theo dịch vụ" cho hai hành động thêm rule. */
    function renderServicePicker(action) {
        if (!["SG_AUTHORIZE_INGRESS", "SG_AUTHORIZE_EGRESS"].includes(action.code)) return;
        const select = selectInput("picker-service",
            SERVICES.map(([name, port]) => ({ value: port, label: `${name} (${port})` })), false);
        select.addEventListener("change", () => {
            if (!select.value) return;
            setValue("protocol", "tcp");
            setValue("from_port", select.value);
            setValue("to_port", select.value);
            syncForm();
        });
        document.getElementById("field-protocol").closest("label")
            .before(el("label", {}, "Điền nhanh theo dịch vụ (không bắt buộc)", select));
    }

    function fieldInput(field, action) {
        const id = `field-${field.name}`;
        let input;
        const options = optionsFor(field, action);

        if (field.kind === "choice") {
            input = el("select", { id }, field.choices.map((c) => el("option", { value: c }, c === "-1" ? "Tất cả (-1)" : c)));
        } else if (field.kind === "bool") {
            input = el("select", { id }, ...(field.name === "egress"
                ? [el("option", { value: "false" }, "Đi vào (Inbound)"), el("option", { value: "true" }, "Đi ra (Outbound)")]
                : [el("option", { value: "false" }, "Không"), el("option", { value: "true" }, "Có")]));
        } else if (Array.isArray(options)) {
            input = selectInput(id, options, field.required);
        } else {
            input = el("input", {
                id, type: ["port", "rule_number"].includes(field.kind) ? "number" : "text",
                required: field.required,
                placeholder: options === null ? "Chưa đọc được danh sách từ AWS, hãy nhập ID" : PLACEHOLDERS[field.kind] || ""
            });
        }

        const label = field.name === "egress" ? "Chiều" : field.label;
        const hint = ["cidr", "cidr4"].includes(field.kind)
            ? el("span", { class: "field-hint", id: `hint-${field.name}`, "aria-live": "polite" }) : null;
        return el("label", {}, `${label}${field.required ? " *" : ""}`, input, hint);
    }

    // ---------- Chọn rule / route / NACL entry có sẵn (cho hành động thu hồi / xóa) ----------

    function existingPicker(action) {
        const sgEgress = { SG_REVOKE_INGRESS: false, SG_REVOKE_EGRESS: true }[action.code];

        if (sgEgress !== undefined) {
            const rules = items("security_group_rules");
            if (!rules) return null;
            const list = rules.filter((r) => r.group_id === value("group_id") && r.egress === sgEgress && r.cidr);
            return {
                label: `Chọn ${sgEgress ? "Outbound" : "Inbound"} rule đang có trên AWS`,
                options: list.map((r) => ({
                    value: r.id,
                    label: `${r.id} · ${r.protocol === "-1" ? "Tất cả" : r.protocol} ` +
                        `${r.protocol === "-1" ? "" : `${r.from_port}-${r.to_port} `}· ${r.cidr}` +
                        (r.description ? ` · ${r.description}` : "")
                })),
                apply: (ruleId) => {
                    const r = list.find((x) => x.id === ruleId);
                    if (!r) return;
                    setValue("protocol", r.protocol);
                    const ports = r.protocol !== "-1";
                    setValue("from_port", ports ? r.from_port : "");
                    setValue("to_port", ports ? r.to_port : "");
                    setValue("cidr", r.cidr);
                    setValue("description", "");   // thu hồi khớp theo giao thức/cổng/CIDR
                }
            };
        }

        if (action.code === "RT_DELETE_ROUTE") {
            const rt = findItem(value("route_table_id"));
            if (!items("route_tables")) return null;
            const routes = ((rt && rt.routes) || []).filter((r) =>
                r.destination && r.target !== "local" && r.origin !== "CreateRouteTable" && r.destination.includes("."));
            return {
                label: "Chọn route đang có trên AWS",
                options: routes.map((r) => ({ value: r.destination, label: `${r.destination} → ${r.target || "--"} (${r.state || ""})` })),
                apply: (dest) => setValue("destination_cidr", dest)
            };
        }

        if (action.code === "NACL_DELETE_ENTRY") {
            const nacl = findItem(value("network_acl_id"));
            if (!items("network_acls")) return null;
            const entries = ((nacl && nacl.entries) || []).filter((e) => e.rule_number !== 32767);
            return {
                label: "Chọn NACL rule đang có trên AWS",
                options: entries.map((e) => ({
                    value: `${e.rule_number}|${e.egress}`,
                    label: `#${e.rule_number} · ${e.egress ? "Outbound" : "Inbound"} · ${e.action} · ` +
                        `proto ${e.protocol} · ${e.cidr || ""}` +
                        (e.ports ? ` · ${e.ports.From}-${e.ports.To}` : "")
                })),
                apply: (key) => {
                    const [num, egress] = key.split("|");
                    setValue("rule_number", num);
                    setValue("egress", egress);
                }
            };
        }

        return null;
    }

    function renderPicker(action) {
        const box = document.getElementById("existing-picker");
        if (box) box.remove();
        const picker = existingPicker(action);
        if (!picker) return;

        const select = selectInput("picker-existing", picker.options, false);
        select.addEventListener("change", () => { picker.apply(select.value); syncForm(); });
        const label = el("label", { id: "existing-picker" },
            `${picker.label} (tự điền các ô bên dưới)`, select);

        const anchor = document.getElementById(`field-${action.resource_field}`);
        anchor.closest("label").after(label);
    }

    // Các ô mà khi đổi sẽ làm thay đổi danh sách của ô khác.
    const DRIVERS = ["vpc_id", "route_table_id", "network_acl_id", "group_id", "internet_gateway_id", "subnet_id"];

    function renderActionFields() {
        const action = catalog.find((a) => a.code === document.getElementById("action-type").value);
        const container = document.getElementById("action-fields");

        // Giữ lại giá trị đã chọn khi vẽ lại (vd. sau khi đổi VPC).
        const kept = {};
        for (const node of container.querySelectorAll("[id^='field-']")) kept[node.id] = node.value;
        container.replaceChildren();

        if (!action) return;

        document.getElementById("action-risk").textContent =
            `Rủi ro mặc định: ${Admin.levelLabel(action.risk)}` +
            (action.long_running ? " · Thao tác có thể mất vài phút." : "") +
            (inventory ? " · Không thấy tài nguyên vừa tạo? Bấm \"Đọc lại từ AWS\" ở đầu trang." : "");

        for (const field of action.fields) {
            container.append(fieldInput(field, action));
            const node = document.getElementById(`field-${field.name}`);
            const old = kept[`field-${field.name}`];
            if (old !== undefined && [...(node.options || [{ value: old }])].some((o) => o.value === old)) {
                node.value = old;
            }
        }

        for (const name of DRIVERS) {
            const node = document.getElementById(`field-${name}`);
            if (node && node.tagName === "SELECT") node.addEventListener("change", renderActionFields);
        }

        if (action.resource_field) renderPicker(action);
        renderServicePicker(action);
        syncForm();
    }

    /** Chế độ "sửa rule": rule mới lấy từ form, rule cũ được thu hồi bằng yêu cầu thứ hai. */
    function setReplacedRule(rule) {
        replacedRule = rule || null;
        document.getElementById("replace-box").hidden = !replacedRule;
        if (!replacedRule) return;

        document.getElementById("replace-old").checked = true;
        renderReplaceCompare();
    }

    function ruleText(protocol, from, to, cidr) {
        const ports = protocol === "-1" ? "Mọi cổng"
            : `${protocol.toUpperCase()} ${String(from) === String(to) ? from : `${from}-${to}`}`;
        return `${ports} · ${cidr}`;
    }

    /** So sánh rule cũ với giá trị đang nhập, cập nhật ngay khi gõ. */
    function renderReplaceCompare() {
        if (!replacedRule) return;

        const p = replacedRule.parameters;
        const protocol = value("protocol");
        const cidr = value("cidr").trim();
        const from = value("from_port");
        const to = value("to_port") || from;
        const oldText = ruleText(p.protocol, p.from_port, p.to_port, p.cidr);
        const complete = cidr && (protocol === "-1" || from);
        const newText = complete ? ruleText(protocol, from, to, cidr) : "Chưa nhập đủ";
        const same = newText === oldText && value("group_id") === p.group_id;
        const [hint, open] = cidrHint(cidr);
        const removing = document.getElementById("replace-old").checked;

        document.getElementById("replace-group").textContent = p.group_id;
        document.getElementById("replace-old-rule").textContent = oldText;
        document.getElementById("replace-new-rule").textContent = same ? "Chưa thay đổi" : newText;
        document.getElementById("replace-old-side").className =
            `rule-side rule-old${removing ? " rule-removed" : ""}`;
        document.getElementById("replace-new-side").className =
            `rule-side ${same || !complete ? "" : open ? "rule-open" : "rule-new"}`;

        const group = value("group_id");
        const wrongGroup = group !== p.group_id;
        const note = document.getElementById("replace-note");
        note.textContent = !group ? `Không thấy ${p.group_id} trên AWS, có thể nhóm này đã bị xóa. Hãy bấm "Đọc lại từ AWS".`
            : wrongGroup ? `Rule mới sẽ thêm vào ${group}, còn rule cũ nằm ở ${p.group_id}. Hãy chọn lại nếu không cố ý.`
            : !removing ? "Rule cũ sẽ được giữ lại nên lỗi vẫn còn."
            : same ? "Hãy đổi cổng hoặc CIDR ở bên dưới. IP cá nhân nhập dạng 203.0.113.5/32."
                : open ? hint
                    : "Sẽ tạo hai yêu cầu: thêm rule mới và xóa rule cũ.";
        note.classList.toggle("field-hint-warn", wrongGroup || !removing || (open && !same));
    }

    /** Tạo yêu cầu thu hồi rule cũ (newId = null nếu rule mới đã có sẵn); trả về các node thông báo. */
    async function requestOldRuleRemoval(rule, newId, justification) {
        let problem;
        try {
            const response = await fetch("/api/changes", {
                method: "POST",
                credentials: "same-origin",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    ...rule,
                    justification: `Xóa rule cũ, ${newId ? `thay bằng yêu cầu #${newId}` : "rule thay thế đã có"}. ${justification}`.slice(0, 1000)
                })
            });
            const result = await response.json();
            if (response.ok && result.status === "SUCCESS") {
                const id = result.data.request_id;
                return [newId ? ` Đã tạo thêm yêu cầu #${id} để xóa rule cũ; hãy thực thi #${newId} trước, rồi đến #${id}. `
                    : `Đã tạo yêu cầu #${id} để xóa rule cũ. Hãy chắc chắn rule thay thế đã được thực thi trước. `,
                    el("a", { href: `/changes#request-${id}` }, `Mở yêu cầu #${id} →`)];
            }
            problem = [result.message, ...((result.details && result.details.items) || [])
                .filter((i) => i.level === "BLOCK").map((i) => i.message)].filter(Boolean).join(" ");
        } catch (error) {
            problem = error.message;
        }
        return [el("span", { class: "error-text" },
            ` CHƯA tạo được yêu cầu xóa rule cũ: ${problem} ` +
            "Nếu rule cũ vẫn còn, hãy bấm \"Thu hồi\" ở rule đó trong bảng Security Group Rule.")];
    }

    function resetActionFields() {
        setReplacedRule(null);
        document.getElementById("ai-proposal-box").hidden = true;
        document.getElementById("change-done").hidden = true;
        document.getElementById("change-error").textContent = "";
        document.getElementById("change-safety").replaceChildren();
        document.getElementById("action-fields").replaceChildren();
        renderActionFields();
    }

    async function loadCatalog() {
        const result = await api("/api/changes/catalog");
        catalog = result.data;
        const select = document.getElementById("action-type");
        select.replaceChildren();

        const groups = {};
        for (const action of catalog) (groups[action.category] ||= []).push(action);

        for (const [category, actions] of Object.entries(groups)) {
            select.append(el("optgroup", { label: category },
                actions.map((a) => el("option", { value: a.code }, a.label))));
        }

        if (!catalog.length) {
            select.append(el("option", { value: "" }, "Bạn chưa được cấp quyền thay đổi tài nguyên nào"));
        }

        renderActionFields();
        if (inventory) renderTable();
    }

    function renderSafety(list, safety) {
        list.replaceChildren();
        for (const item of (safety && safety.items) || []) {
            list.append(Admin.safetyItem(item));
        }
    }

    // ---------- AI đề xuất phương án (Subnet, Inbound/Outbound) ----------
    // Chỉ là gợi ý hiển thị nút: backend tự kiểm tra lại quyền, Safety Check và phạm vi hỗ trợ.
    const AI_FIXABLE = {
        SUBNET_CREATE: ["SUBNET_SIZE", "SUBNET_OUTSIDE_VPC", "SUBNET_OVERLAP"],
        SG_AUTHORIZE_INGRESS: ["PUBLIC_ALL_TRAFFIC", "PUBLIC_SENSITIVE_PORT", "PUBLIC_WIDE_PORT_RANGE", "PUBLIC_EXPOSURE", "PUBLIC_ICMP"],
        SG_AUTHORIZE_EGRESS: ["PUBLIC_ALL_TRAFFIC", "PUBLIC_SENSITIVE_PORT", "PUBLIC_WIDE_PORT_RANGE", "PUBLIC_EXPOSURE", "PUBLIC_ICMP"]
    };
    let lastDraft = null;

    function formParameters(action) {
        const parameters = {};
        for (const field of action.fields) {
            const value = document.getElementById(`field-${field.name}`).value.trim();
            if (value !== "") parameters[field.name] = value;
        }
        // Để trống "Đến cổng" nghĩa là chỉ một cổng, đúng như câu tóm tắt đang hiện.
        if (SG_ACTIONS[action.code] && parameters.from_port && !parameters.to_port) {
            parameters.to_port = parameters.from_port;
        }
        return parameters;
    }

    function showAiBox(action, parameters, safety) {
        const box = document.getElementById("ai-proposal-box");
        const fixable = AI_FIXABLE[action.code] || [];
        const show = Boolean(safety && (safety.items || []).some((i) => fixable.includes(i.code)));
        box.hidden = !show;
        document.getElementById("ai-proposal-result").replaceChildren();
        document.getElementById("ai-propose").disabled = false;
        lastDraft = show ? { action_type: action.code, parameters } : null;
    }

    async function requestAiProposal() {
        if (!lastDraft) return;
        const button = document.getElementById("ai-propose");
        const output = document.getElementById("ai-proposal-result");
        button.disabled = true;
        output.replaceChildren(el("p", { class: "note" }, "AI đang phân tích (thường 5–60 giây)..."));

        try {
            const response = await fetch("/api/proposals/draft", {
                method: "POST",
                credentials: "same-origin",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(lastDraft)
            });
            const result = await response.json();
            if (!response.ok || result.status !== "SUCCESS") {
                output.replaceChildren(el("p", { class: "error-text" }, result.message || "AI chưa đề xuất được phương án."));
                button.disabled = false;
                return;
            }
            const item = result.data;
            output.replaceChildren(
                el("p", {}, el("strong", {}, `Phương án #${item.proposal_id}: `),
                    `${item.original_parameters.cidr} → ${item.proposed_parameters.cidr}`),
                Admin.proposalPlan(item),
                el("p", {}, result.message + " ", el("a", { href: "/changes#proposals" }, "Xem tại Trung tâm phê duyệt"))
            );
            toast(result.message);
            window.SidebarBadges?.refresh();
        } catch (error) {
            output.replaceChildren(el("p", { class: "error-text" }, error.message));
            button.disabled = false;
        }
    }

    // ADMIN chọn "Tự sửa bằng tay" ở Trung tâm phê duyệt -> mở form với tham số gốc.
    function applyPrefill() {
        let data = null;
        try { data = JSON.parse(sessionStorage.getItem("prefillChange") || "null"); } catch { data = null; }
        sessionStorage.removeItem("prefillChange");
        if (!data || !catalog.some((a) => a.code === data.action_type)) return;

        document.getElementById("action-type").value = data.action_type;
        resetActionFields();
        for (const [name, val] of Object.entries(data.parameters || {})) setValue(name, val);
        renderActionFields();
        for (const [name, val] of Object.entries(data.parameters || {})) setValue(name, val);
        syncForm();
        setReplacedRule(data.replaces);
        document.getElementById("justification").value = data.note || "";
        document.getElementById("change-form").scrollIntoView({ behavior: "smooth" });
        toast(data.replaces ? "Đã điền sẵn thông tin rule. Hãy đổi cổng hoặc CIDR rồi gửi yêu cầu."
            : "Đã mở form với tham số gốc để bạn tự sửa.");
    }

    /** Rule thay thế đã có sẵn (hoặc đang chờ duyệt): vẫn cho xóa rule cũ, nhưng phải do người dùng bấm. */
    function offerOldRuleRemoval(rule, parameters, status, details, justification) {
        const exists = status === 409 || ((details && details.items) || []).some((i) => i.code === "RULE_EXISTS");
        const unchanged = ["group_id", "protocol", "from_port", "to_port", "cidr"]
            .every((name) => String(parameters[name] ?? "") === String(rule.parameters[name] ?? ""));
        if (!exists || unchanged) return;

        const done = document.getElementById("change-done");
        const button = el("button", {
            type: "button", class: "btn-secondary btn-small",
            onclick: async () => {
                button.disabled = true;
                done.replaceChildren(...await requestOldRuleRemoval(rule, null, justification));
                setReplacedRule(null);
                window.SidebarBadges?.refresh();
            }
        }, "Chỉ xóa rule cũ");
        done.replaceChildren("Rule mới đã có hoặc đang chờ duyệt, còn rule cũ vẫn chưa được xóa. ", button);
        done.hidden = false;
    }

    async function submitChange(event) {
        event.preventDefault();
        const errorBox = document.getElementById("change-error");
        const safetyList = document.getElementById("change-safety");
        errorBox.textContent = "";
        safetyList.replaceChildren();

        const action = catalog.find((a) => a.code === document.getElementById("action-type").value);
        if (!action) return;

        const parameters = formParameters(action);
        // Chốt lựa chọn ngay lúc bấm gửi, không đổi theo thao tác trong lúc chờ.
        const justification = document.getElementById("justification").value;
        const editing = replacedRule;
        const oldRule = document.getElementById("replace-old").checked ? replacedRule : null;
        document.getElementById("ai-proposal-box").hidden = true;
        const done = document.getElementById("change-done");
        const submit = event.target.querySelector("button[type=submit]");
        done.hidden = true;
        submit.disabled = true;
        submit.textContent = "Đang kiểm tra an toàn...";

        try {
            const response = await fetch("/api/changes", {
                method: "POST",
                credentials: "same-origin",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    action_type: action.code,
                    parameters,
                    justification
                })
            });
            const result = await response.json();

            if (!response.ok || result.status !== "SUCCESS") {
                errorBox.textContent = result.message || "Không thể tạo yêu cầu.";
                renderSafety(safetyList, result.details);
                // Phương án AI không mang theo việc xóa rule cũ nên không dùng khi đang sửa rule.
                if (response.status === 422 && !editing) showAiBox(action, parameters, result.details);
                if (oldRule) offerOldRuleRemoval(oldRule, parameters, response.status, result.details, justification);
                return;
            }

            renderSafety(safetyList, result.data.safety);
            toast(`${result.message} (#${result.data.request_id})`);
            document.getElementById("justification").value = "";
            setReplacedRule(null);
            const approved = result.data.status === "APPROVED";
            done.replaceChildren(
                `Đã tạo yêu cầu #${result.data.request_id}, AWS chưa thay đổi. ` +
                    (approved ? "Yêu cầu đã được duyệt, còn bước thực thi. " : "Bước tiếp theo: ADMIN phê duyệt, sau đó thực thi. "),
                el("a", { href: `/changes#request-${result.data.request_id}` }, "Mở yêu cầu →"));
            done.hidden = false;
            if (oldRule) done.append(...await requestOldRuleRemoval(oldRule, result.data.request_id, justification));
            window.SidebarBadges?.refresh();
        } catch (error) {
            errorBox.textContent = error.message;
        } finally {
            submit.disabled = false;
            submit.textContent = "Gửi yêu cầu";
        }
    }

    document.addEventListener("DOMContentLoaded", () => {
        document.getElementById("reload-inventory").addEventListener("click", loadInventory);
        document.getElementById("action-type").addEventListener("change", resetActionFields);
        document.getElementById("change-form").addEventListener("submit", submitChange);
        document.getElementById("action-fields").addEventListener("input", syncForm);
        document.getElementById("replace-old").addEventListener("change", renderReplaceCompare);
        document.getElementById("inventory-search").addEventListener("input", () => { if (inventory) renderTable(); });
        document.getElementById("ai-propose").addEventListener("click", requestAiProposal);
        const inventoryLoaded = loadInventory();
        Admin.watchAudit(document.getElementById("audit-live"));

        // Tự đọc lại Live Inventory mỗi 60 giây (chỉ khi tab đang hiển thị và không đang nhập form).
        setInterval(() => {
            const typing = document.activeElement && document.getElementById("change-form").contains(document.activeElement);
            if (document.getElementById("auto-refresh").checked && !document.hidden && !typing) {
                loadInventory();
                Admin.watchAudit(document.getElementById("audit-live"));
            }
        }, 60000);

        loadCatalog().then(() => inventoryLoaded).then(applyPrefill).catch((error) => {
            document.getElementById("change-error").textContent = error.message;
        });
    });

})();
