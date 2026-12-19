# Thu vien doc va xu ly bo quy tac bao mat dinh dang JSON.
import json
# Thu vien quan ly duong dan tep va thu muc.
from pathlib import Path
# Import thuat toan tinh diem rui ro bao mat.
from audit.risk_scoring import calculate_risk
# Import thuat toan phan loai muc do rui ro.
from audit.risk_classification import classify_risk

# Tai su dung cac ham xu ly co ban tu Engine 2.0.
from audit.security_audit_engine import (
    normalize_protocol,
    get_public_sources,
    build_finding
)

# Xac dinh thu muc goc cua du an.
BASE_DIR = Path(__file__).resolve().parent.parent

# Duong dan den bo quy tac bao mat Ground Truth 3.0.
GROUND_TRUTH_FILE = (
    BASE_DIR / "ground_truth" /
    "security_ground_truth_v3.json"
)


# Ham doc va kiem tra tinh hop le cua bo quy tac bao mat.
def load_ground_truth():
    # Doc noi dung JSON va chuyen thanh doi tuong Python.
    data = json.loads(
        GROUND_TRUTH_FILE.read_text(
            # Ho tro doc tep UTF-8 co hoac khong co BOM.
            encoding="utf-8-sig"
        )
    )

    # Kiem tra phien ban Ground Truth tuong thich voi Engine.
    if data.get("version") != "3.0":
        raise ValueError("Invalid Ground Truth version")

    # Trich xuat danh sach quy tac bao mat.
    rules = data["rules"]

    # Bao dam bo quy tac chua dung 9 quy tac theo thiet ke.
    if len(rules) != 9:
        raise ValueError("Unexpected rule count")

    # Tra ve danh sach quy tac da duoc kiem tra.
    return rules


# Danh gia mot cau hinh Security Group theo tieu chi Ground Truth.
def evaluate_rule(permission, rule, direction):
    # Lay tap tieu chi phat hien cua quy tac hien tai.
    criteria = rule["detection_criteria"]

    # Chuan hoa giao thuc mang truoc khi doi chieu.
    protocol = normalize_protocol(
        permission.get("IpProtocol", "")
    )

    # Lay cong bat dau cua khoang cong duoc cho phep.
    start = permission.get("FromPort")
    # Lay cong ket thuc cua khoang cong duoc cho phep.
    end = permission.get("ToPort")

    # Tim giao giua CIDR cong khai thuc te va CIDR trong Ground Truth.
    sources = sorted(
        set(get_public_sources(permission))
        & set(criteria["cidrs"])
    )

    # Kiem tra chieu luu luong inbound hoac outbound.
    direction_match = (
        direction == criteria["direction"]
    )

    # Kiem tra giao thuc thuc te co khop giao thuc yeu cau.
    protocol_match = (
        protocol == criteria["protocol"]
    )

    # Lay che do doi chieu cong mang cua quy tac.
    port_mode = criteria["port_match"]

    # Che do ANY khong yeu cau kiem tra cong cu the.
    if port_mode == "ANY":
        port_match = True

    # Kiem tra cong dich vu co nam trong khoang cong thuc te.
    elif port_mode == "RANGE_CONTAINS":
        port_match = (
            # Bao dam cong bat dau ton tai truoc khi so sanh.
            start is not None
            # Bao dam cong ket thuc ton tai truoc khi so sanh.
            and end is not None
            # Xac dinh cong yeu cau nam trong khoang cong cho phep.
            and start <= criteria["port"] <= end
        )

    else:
        # Tu choi che do doi chieu cong khong duoc ho tro.
        raise ValueError("Unsupported port match mode")

    # Chi ho tro toan tu ALL: tat ca tieu chi phai thoa man.
    if criteria["match_operator"] != "ALL":
        raise ValueError("Unsupported match operator")

    # Chi ho tro CIDR khop it nhat mot gia tri trong danh sach.
    if criteria["cidr_match"] != "ANY_OF":
        raise ValueError("Unsupported CIDR match mode")

    # Xay dung bang chung chi tiet cho tung tieu chi kiem toan.
    checks = {
        # Luu chieu luu luong mong doi, thuc te va ket qua doi chieu.
        "direction": {
            "expected": criteria["direction"],
            "actual": direction,
            "matched": direction_match
        },
        # Luu giao thuc mong doi, thuc te va ket qua doi chieu.
        "protocol": {
            "expected": criteria["protocol"],
            "actual": protocol,
            "matched": protocol_match
        },
        # Luu toan tu, cong yeu cau va khoang cong thuc te.
        "port": {
            "operator": port_mode,
            "expected": criteria["port"],
            "actual_from": start,
            "actual_to": end,
            "matched": port_match
        },
        # Luu danh sach CIDR mong doi va cac CIDR thuc te khop.
        "cidr": {
            "expected": criteria["cidrs"],
            "actual_matched": sources,
            # Xac nhan khop CIDR khi tap giao khong rong.
            "matched": bool(sources)
        }
    }

    # Chi xac nhan phat hien khi tat ca tieu chi deu khop.
    matched = all(
        item["matched"]
        for item in checks.values()
    )

    # Tra ve ket qua danh gia kem bang chung phat hien.
    return {
        "matched": matched,
        "match_operator": "ALL",
        "checks": checks,
        "matched_sources": sources
    }


# Thuat toan kiem toan Security Group phien ban 3.0.
def audit_security_groups(security_groups):
    rules = load_ground_truth()

    # Khoi tao danh sach phat hien bao mat.
    findings = []
    # Luu dinh danh da xu ly de loai bo phat hien trung lap.
    seen_ids = set()

    # Anh xa chieu luu luong voi truong du lieu tu AWS.
    directions = [
        # Danh sach quy tac kiem soat luu luong di vao.
        ("inbound", "IpPermissions"),
        # Danh sach quy tac kiem soat luu luong di ra.
        ("outbound", "IpPermissionsEgress")
    ]

    # Buoc 1: Duyet tung Security Group trong du lieu dau vao.
    for group in security_groups:
        # Buoc 2: Kiem tra ca hai chieu luu luong mang.
        for direction, field in directions:
            # Buoc 3: Duyet tung quy tac mang cua Security Group.
            for permission in group.get(field, []):
                # Buoc 4: Doi chieu voi tung quy tac Ground Truth.
                for rule in rules:
                    # Danh gia cau hinh va thu thap bang chung doi chieu.
                    evidence = evaluate_rule(
                        permission,
                        rule,
                        direction
                    )

                    # Bo qua neu cau hinh khong thoa man day du tieu chi.
                    if not evidence["matched"]:
                        continue

                    # Buoc 5: Tao doi tuong phat hien bao mat co ban.
                    finding = build_finding(
                        group,
                        permission,
                        rule,
                        direction,
                        evidence["matched_sources"]
                    )

                    # Lay dinh danh SHA-256 cua phat hien.
                    finding_id = finding["FindingId"]

                    # Bo qua phat hien neu dinh danh da ton tai.
                    if finding_id in seen_ids:
                        continue

                    # Ghi nhan phien ban thuat toan kiem toan.
                    finding["AuditEngineVersion"] = "3.0"
                    # Ghi nhan phien ban bo quy tac bao mat.
                    finding["GroundTruthVersion"] = "3.0"
                    # Bo sung ten quy tac da duoc doi chieu.
                    finding["RuleName"] = rule["rule_name"]
                    # Luu bang chung chi tiet giai thich vi sao quy tac khop.
                    finding["DetectionEvidence"] = evidence

                    # Bo sung muc tieu bao mat cua quy tac.
                    finding["SecurityObjective"] = (
                        rule["security_objective"]
                    )

                    # Luu chinh sach danh gia rui ro tu Ground Truth.
                    finding["RiskPolicy"] = (
                        rule["risk_assessment"]
                    )

                    # Buoc 6: Tinh diem rui ro dua tren thong tin phat hien.
                    finding["RiskAssessment"] = (
                        # Goi mo hinh tinh diem rui ro cua he thong.
                        calculate_risk(finding)
                    )

                    # Buoc 7: Phan loai muc do rui ro va nhu cau xem xet ngu canh.
                    finding["RiskClassification"] = (
                        # Phan loai dua tren diem rui ro va ma quy tac.
                        classify_risk(
                            finding["RiskAssessment"]["score"],
                            finding["RuleId"]
                        )
                    )

                    # Bo sung thong tin ve tac dong bao mat tiem an.
                    finding["PotentialImpact"] = (
                        rule["potential_impact"]
                    )

                    # Lay cac buoc khac phuc duoc dinh nghia trong Ground Truth.
                    finding["RemediationSteps"] = (
                        rule["remediation_steps"]
                    )

                    # Lay tieu chi kiem chung sau khi thuc hien khac phuc.
                    finding["VerificationCriteria"] = (
                        rule["verification_criteria"]
                    )

                    # Ghi nhan gioi han cua quy tac va kha nang danh gia.
                    finding["Limitations"] = (
                        rule["limitations"]
                    )

                    # Luu danh sach tai lieu tham khao neu co.
                    finding["References"] = (
                        rule["references"]
                    )

                    # Danh dau phat hien da duoc xu ly.
                    seen_ids.add(finding_id)
                    # Them phat hien hoan chinh vao danh sach ket qua.
                    findings.append(finding)

    # Buoc 8: Tra ve toan bo ket qua kiem toan.
    return findings


# Diem khoi chay truc tiep de kiem tra khoi tao Engine.
if __name__ == "__main__":
    rules = load_ground_truth()

    # Hien thi thong tin phien ban va ket qua khoi tao.
    print("AWS SECURITY AUDIT ENGINE 3.0")
    print("GROUND TRUTH VERSION: 3.0")
    print("TOTAL RULES:", len(rules))
    print("ENGINE INITIALIZATION: PASS")
