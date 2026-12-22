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
        security_group_rules: [["id", "Rule ID"], ["group_id", "Group"], ["egress", "Outbound"], ["protocol", "Giao thức"], ["from_port", "Từ"], ["to_port", "Đến"], ["cidr", "CIDR"]],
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

        for (const row of item.items) {
            body.append(el("tr", { class: row.id === selectedId ? "row-selected" : null },
                columns.map(([key]) => el("td", {}, display(row[key]))),
                selectable ? el("td", {}, el("button", {
                    type: "button", class: "btn-secondary btn-small",
                    title: "Điền tài nguyên này vào form Tạo yêu cầu thay đổi",
                    onclick: () => selectResource(currentType, row)
                }, "Chọn")) : null));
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

    function fieldInput(field, action) {
        const id = `field-${field.name}`;
        let input;
        const options = optionsFor(field, action);

        if (field.kind === "choice") {
            input = el("select", { id }, field.choices.map((c) => el("option", { value: c }, c === "-1" ? "Tất cả (-1)" : c)));
        } else if (field.kind === "bool") {
            input = el("select", { id }, el("option", { value: "false" }, "false"), el("option", { value: "true" }, "true"));
        } else if (Array.isArray(options)) {
            input = selectInput(id, options, field.required);
        } else {
            input = el("input", {
                id, type: ["port", "rule_number"].includes(field.kind) ? "number" : "text",
                required: field.required,
                placeholder: options === null ? "Inventory chưa sẵn sàng – nhập ID" : ""
            });
        }

        return el("label", {}, `${field.label}${field.required ? " *" : ""}`, input);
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
        select.addEventListener("change", () => picker.apply(select.value));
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
            `Rủi ro mặc định: ${Admin.levelLabel(action.risk)} · Quyền cần có: ${action.permission}` +
            (action.long_running ? " · Thao tác có thể mất vài phút." : "") +
            (inventory ? " · Danh sách lấy từ Live Inventory, bấm \"Đọc lại từ AWS\" để cập nhật." : "");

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
    }

    function resetActionFields() {
        document.getElementById("ai-proposal-box").hidden = true;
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
                el("p", { class: "note" }, item.explanation),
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
        document.getElementById("justification").value = data.note || "";
        document.getElementById("change-form").scrollIntoView({ behavior: "smooth" });
        toast("Đã mở form với tham số gốc để bạn tự sửa.");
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
        document.getElementById("ai-proposal-box").hidden = true;

        try {
            const response = await fetch("/api/changes", {
                method: "POST",
                credentials: "same-origin",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    action_type: action.code,
                    parameters,
                    justification: document.getElementById("justification").value
                })
            });
            const result = await response.json();

            if (!response.ok || result.status !== "SUCCESS") {
                errorBox.textContent = result.message || "Không thể tạo yêu cầu.";
                renderSafety(safetyList, result.details);
                if (response.status === 422) showAiBox(action, parameters, result.details);
                return;
            }

            renderSafety(safetyList, result.data.safety);
            toast(`${result.message} (#${result.data.request_id})`);
            document.getElementById("justification").value = "";
        } catch (error) {
            errorBox.textContent = error.message;
        }
    }

    document.addEventListener("DOMContentLoaded", () => {
        document.getElementById("reload-inventory").addEventListener("click", loadInventory);
        document.getElementById("action-type").addEventListener("change", resetActionFields);
        document.getElementById("change-form").addEventListener("submit", submitChange);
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
