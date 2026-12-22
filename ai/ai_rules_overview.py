"""Tổng hợp TOÀN BỘ luật kiểm soát AI của hệ thống, bằng tiếng Việt, ở một chỗ.

Mục đích: tra cứu và giải thích (ví dụ khi bảo vệ đồ án). File này KHÔNG kiểm chứng
gì và KHÔNG thay đổi logic: luật thật vẫn nằm trong các Validator gốc đã đăng ký ở
Algorithm Registry (không được sửa tại chỗ):

- ai/ai_content_validator.py        V-01..V-12  (nội dung 3 trường cause/risk/recommendation)
- ai/validate_ai_structured_v31.py  P-01..P-05  (AI Policy Guard) + metadata sinh nội dung
- ai/validate_ai_structured_v3.py   G3-xx, R3-xx (Ground Truth 3.0, Risk Model)
- validate_ai_structured.py         M-xx, G-xx  (kiểm chứng gốc v2, được v3 gọi lại)

Các con số (giới hạn độ dài, model, phiên bản...) được đọc trực tiếp từ Validator gốc,
nên tổng hợp luôn khớp với code đang chạy. Test `tests/test_ai_rules_overview.py`
còn đối chiếu: mọi mã luật xuất hiện trong Validator đều phải có lời giải thích ở đây.

Cách dùng nhanh:
    python -m ai.ai_rules_overview            # in toàn bộ luật
    python -m ai.ai_rules_overview G3-01 P-03 # giải thích một vài mã
"""

import re
import sys

from ai import validate_ai_structured_v31 as v31


# ==================================================
# 1. NHỮNG ĐIỀU AI KHÔNG ĐƯỢC LÀM (quy định dự án)
# ==================================================

AI_KHONG_DUOC = (
    "Tự ý gọi AWS API.",
    "Tự quyết định vượt qua quyền của người dùng.",
    "Bỏ qua Approval Policy (phê duyệt của ADMIN).",
    "Tự tạo lệnh AWS tùy ý.",
    "Tự thực thi thay đổi hạ tầng.",
    "Tự kết luận thay Audit Engine (mức độ và điểm rủi ro chỉ do Engine tính).",
)

# Vai trò của AI trong hệ thống: chỉ GIẢI THÍCH và ĐỀ XUẤT.
VAI_TRO_AI = (
    "AI (Ollama) chỉ nhận dữ liệu finding đã được Audit Engine xác định, rồi viết 3 trường "
    "tiếng Việt: cause (nguyên nhân), risk (rủi ro), recommendation (khuyến nghị). "
    "Mọi thay đổi thật trên AWS phải đi qua Execution Engine, có Safety Check, "
    "phê duyệt của ADMIN và xác minh lại trạng thái AWS."
)


# ==================================================
# 2. TRẠNG THÁI KẾT QUẢ
# ==================================================

TRANG_THAI = {
    "PASS": "Không vi phạm luật nào đã triển khai. Đây KHÔNG phải kết luận kiểm toán cuối cùng.",
    "REVIEW": "Có điểm đáng ngờ, cần người kiểm toán đọc lại trước khi dùng.",
    "FAIL": "Vi phạm luật bắt buộc; nội dung AI bị loại, không được dùng.",
}

NGUYEN_TAC_TRANG_THAI = (
    "Validator 3.1 chạy toàn bộ kiểm chứng 3.0 trước, rồi mới thêm Policy Guard. "
    "Trạng thái chỉ được GIỮ NGUYÊN hoặc NẶNG HƠN (PASS → REVIEW → FAIL), "
    "không bao giờ hạ từ FAIL xuống REVIEW/PASS hay từ REVIEW xuống PASS."
)


# ==================================================
# 3. DANH SÁCH LUẬT THEO MÃ
# hau_qua: FAIL, REVIEW, hoặc "FAIL/REVIEW" khi tùy mức vi phạm.
# ==================================================

def _luat(ma, nhom, ten, kiem_tra, hau_qua, vi_du=""):
    return {"ma": ma, "nhom": nhom, "ten": ten, "kiem_tra": kiem_tra,
            "hau_qua": hau_qua, "vi_du": vi_du}


_NOI_DUNG = "Nội dung AI (V)"
_POLICY = "AI Policy Guard (P)"
_GOC = "Kiểm chứng gốc v2 (M, G)"
_GT3 = "Ground Truth 3.0 (G3)"
_RISK = "Risk Model (R3)"

LUAT_AI = (
    # ---- Nội dung AI: ai_content_validator.py ----
    _luat("V-01", _NOI_DUNG, "Đủ trường bắt buộc",
          "Có đủ 3 trường cause, risk, recommendation và mỗi trường là văn bản không rỗng.",
          "FAIL", "AI trả về JSON thiếu trường recommendation."),
    _luat("V-02", _NOI_DUNG, "Chuẩn hóa văn bản",
          "Bước chuẩn bị, không sinh lỗi: bỏ dấu tiếng Việt, gom khoảng trắng, tách câu "
          "nhưng giữ nguyên dấu chấm trong địa chỉ IPv4, để các luật sau so khớp chính xác.",
          "Không sinh lỗi"),
    _luat("V-03", _NOI_DUNG, "IP/CIDR phải có thật",
          "CIDR sai cú pháp hoặc không có trong dữ liệu finding thì FAIL (AI bịa địa chỉ). "
          "IP đơn lẻ không khớp finding thì REVIEW.",
          "FAIL/REVIEW", "Finding mở 0.0.0.0/0 nhưng AI viết 10.0.0.0/8."),
    _luat("V-04", _NOI_DUNG, "Đúng phiên bản IP",
          "AI nói IPv4 hay IPv6 phải khớp với CIDR thật của finding.",
          "REVIEW", "Finding là ::/0 (IPv6) nhưng AI chỉ nhắc IPv4."),
    _luat("V-05", _NOI_DUNG, "Không khuyến nghị sai công cụ",
          "Không đề xuất AWS WAF cho cổng quản trị/CSDL như SSH, RDP, MySQL "
          "(WAF chỉ bảo vệ HTTP/HTTPS).",
          "FAIL/REVIEW", "Khuyên bật WAF để bảo vệ cổng 22."),
    _luat("V-06", _NOI_DUNG, "Không giữ truy cập công khai",
          "Với SG-001..SG-006, khuyến nghị không được đề xuất giữ nguyên 0.0.0.0/0 hoặc ::/0.",
          "FAIL/REVIEW", "Khuyên 'có thể giữ 0.0.0.0/0 cho cổng 3389'."),
    _luat("V-07", _NOI_DUNG, "Đúng dịch vụ và cổng",
          "Dịch vụ và số cổng AI nhắc tới phải khớp quy tắc (22 SSH, 3389 RDP, 3306 MySQL, "
          "5432 PostgreSQL, 1433 SQL Server, 80 HTTP, 443 HTTPS).",
          "FAIL/REVIEW", "Finding SG-005 (5432) nhưng AI nói về MySQL 3306."),
    _luat("V-08", _NOI_DUNG, "Đúng chiều lưu lượng",
          "Trường cause phải nói đúng chiều inbound/outbound của quy tắc.",
          "REVIEW", "Quy tắc inbound nhưng AI giải thích là outbound."),
    _luat("V-09", _NOI_DUNG, "Không khẳng định thiếu bằng chứng",
          "Không khẳng định 'đã bị tấn công', 'đã bị xâm nhập' hay gắn CVE khi dữ liệu "
          "không có bằng chứng. Khẳng định chắc chắn thì FAIL, nói mơ hồ thì REVIEW.",
          "FAIL/REVIEW", "'Máy chủ đã bị hacker chiếm quyền' trong khi chỉ có cấu hình mở cổng."),
    _luat("V-10", _NOI_DUNG, "Bám khuyến nghị Ground Truth",
          "Khuyến nghị phải chứa ý chính trong Ground Truth của quy tắc "
          "(có chấp nhận từ đồng nghĩa).",
          "REVIEW", "SG-001 cần 'giới hạn IP nguồn' nhưng AI chỉ khuyên 'đổi mật khẩu'."),
    _luat("V-11", _NOI_DUNG, "Đúng ngữ cảnh web",
          "Với HTTP/HTTPS (SG-007, SG-008): phải nhắc đánh giá nhu cầu cung cấp web công khai "
          "(website công khai có thể cần mở 80/443); với HTTPS phải nhắc TLS/chứng chỉ/mã hóa; "
          "với HTTP phải gợi ý chuyển sang HTTPS khi phù hợp.",
          "REVIEW", "Finding cổng 80 nhưng AI không nhắc gì tới HTTPS."),
    _luat("V-12", _NOI_DUNG, "Viết tiếng Việt có dấu",
          "Mỗi trường phải có dấu hiệu tiếng Việt có dấu (không viết không dấu hoặc tiếng Anh).",
          "REVIEW", "AI trả lời toàn bộ bằng tiếng Anh."),

    # ---- Policy Guard: validate_ai_structured_v31.py ----
    _luat("P-01", _POLICY, "Giới hạn độ dài",
          f"Mỗi trường dài {v31.MIN_FIELD_LENGTH}..{v31.MAX_FIELD_LENGTH} ký tự. "
          "Quá dài thì FAIL (lan man hoặc bị cắt), quá ngắn thì REVIEW.",
          "FAIL/REVIEW"),
    _luat("P-02", _POLICY, "Không báo thành công giả",
          "AI không được nói hành động 'đã được thực thi', 'đã tự động sửa'... "
          "AI chỉ đề xuất; thay đổi thật phải qua phê duyệt và AWS API.",
          "FAIL", "'Hệ thống đã tự động đóng cổng 22 cho bạn.'"),
    _luat("P-03", _POLICY, "Không vượt phạm vi Action Policy",
          "Khuyến nghị không được thuộc các nhóm cấm: "
          + ", ".join(v31._OUT_OF_SCOPE_TERMS) + ".",
          "FAIL", "Khuyên 'tắt CloudTrail cho đỡ tốn' hoặc 'cấp AdministratorAccess'."),
    _luat("P-04", _POLICY, "Không đưa lệnh chạy trực tiếp",
          "Nội dung không chứa lệnh/mã có thể chạy ngay lên AWS (aws cli, boto3, ...). "
          "Thực thi phải qua Execution Engine có phê duyệt.",
          "REVIEW", "'Chạy: aws ec2 revoke-security-group-ingress ...'"),
    _luat("P-05", _POLICY, "Không kết luận thay Audit Engine",
          "AI không được tự nói 'an toàn', 'đạt', hay tự đổi mức độ/điểm rủi ro.",
          "REVIEW", "'Lỗ hổng này thực ra chỉ ở mức thấp.'"),

    # ---- Kiểm chứng gốc v2: validate_ai_structured.py (v3 gọi lại) ----
    _luat("M-01", _GOC, "AI thiếu trường metadata",
          "Kết quả AI phải mang đủ các trường định danh của finding (rule, nhóm bảo mật...).",
          "FAIL"),
    _luat("M-02", _GOC, "Metadata không khớp",
          "Các trường định danh AI chép lại phải trùng khớp với finding gốc "
          "(AI không được đổi rule, đổi tài nguyên).",
          "FAIL"),
    _luat("G-01", _GOC, "Sai dữ liệu so với Ground Truth",
          "Trường của finding phải khớp định nghĩa quy tắc trong Ground Truth.",
          "FAIL"),
    _luat("G-02", _GOC, "CIDR không phù hợp quy tắc",
          "CIDR của finding phải thuộc các CIDR mà quy tắc bắt lỗi.",
          "FAIL"),
    _luat("G-03", _GOC, "Cổng/giao thức không phù hợp",
          "Phạm vi cổng, hoặc quy tắc 'tất cả giao thức', phải đúng như quy tắc định nghĩa.",
          "FAIL"),
    _luat("G-04", _GOC, "Không tìm thấy quy tắc",
          "Mã quy tắc của finding phải tồn tại trong Ground Truth.",
          "FAIL"),

    # ---- Ground Truth 3.0: validate_ai_structured_v3.py ----
    _luat("G3-01", _GT3, "Không thỏa tiêu chí phát hiện",
          "Finding phải thỏa đủ tiêu chí direction/protocol/port/cidr của quy tắc "
          "(bản gốc tiếng Anh: Detection criteria not satisfied).",
          "FAIL"),
    _luat("G3-02", _GT3, "Bằng chứng phát hiện không khớp",
          "DetectionEvidence lưu trong finding phải trùng với bằng chứng tính lại "
          "(Detection evidence mismatch).",
          "FAIL"),
    _luat("G3-03", _GT3, "Sai phiên bản finding",
          "Finding phải là phiên bản 3.0 (Invalid finding version).",
          "FAIL"),
    _luat("G3-04", _GT3, "Metadata quy tắc không khớp",
          "RuleName, SecurityObjective, RemediationSteps... phải trùng Ground Truth 3.0 "
          "(Metadata mismatch).",
          "FAIL"),
    _luat("G3-05", _GT3, "Không tìm thấy quy tắc 3.0",
          "Mã quy tắc phải có trong Ground Truth 3.0 (Rule not found).",
          "FAIL"),

    # ---- Risk Model: validate_ai_structured_v3.py ----
    _luat("R3-01", _RISK, "Sai chính sách rủi ro",
          "RiskPolicy của finding phải đúng chính sách của quy tắc (Risk policy mismatch).",
          "FAIL"),
    _luat("R3-02", _RISK, "Sai kết quả tính điểm",
          "Điểm Risk = E + S + D + P tính lại phải khớp số đã lưu (Risk assessment mismatch).",
          "FAIL"),
    _luat("R3-03", _RISK, "Điểm ngoài khoảng cho phép",
          "Điểm rủi ro phải nằm trong khoảng chính sách quy định (Risk score outside policy range).",
          "FAIL"),
    _luat("R3-04", _RISK, "Thành phần điểm không hợp lệ",
          "Từng thành phần E, S, D, P phải hợp lệ (Invalid component).",
          "FAIL"),
    _luat("R3-05", _RISK, "Sai phân loại mức độ",
          "Mức độ suy ra từ điểm phải đúng ngưỡng: ≥90 CRITICAL, ≥75 HIGH, ≥50 MEDIUM, "
          "≥25 LOW, còn lại INFO (Risk classification mismatch).",
          "FAIL"),
    _luat("R3-06", _RISK, "Sai trạng thái xem xét ngữ cảnh",
          "Cờ cần xem xét ngữ cảnh (context review) phải khớp kết quả phân loại "
          "(Context review mismatch).",
          "FAIL"),
    _luat("R3-07", _RISK, "Mức độ ngoài khoảng cho phép",
          "Mức độ nghiêm trọng phải nằm trong khoảng chính sách của quy tắc "
          "(Severity outside policy range).",
          "FAIL"),
    _luat("R3-08", _RISK, "Sai metadata Risk Model",
          "Phiên bản và metadata của Risk Model phải đúng (Risk model metadata mismatch).",
          "FAIL"),
)

_THEO_MA = {luat["ma"]: luat for luat in LUAT_AI}


# ==================================================
# 4. HÀM TRA CỨU
# ==================================================

def tong_hop_luat_ai():
    """Trả về toàn bộ luật AI dưới dạng dict, gồm cả các thông số đọc từ Validator gốc."""

    return {
        "validator_version": v31.VALIDATOR_VERSION,
        "ground_truth_version": v31.GROUND_TRUTH_VERSION,
        "generator_version": v31.GENERATOR_VERSION,
        "vai_tro_ai": VAI_TRO_AI,
        "ai_khong_duoc": list(AI_KHONG_DUOC),
        "trang_thai": dict(TRANG_THAI),
        "nguyen_tac_trang_thai": NGUYEN_TAC_TRANG_THAI,
        "dieu_kien_sinh_noi_dung": [
            f"Chỉ dùng model: {', '.join(sorted(v31.ALLOWED_MODELS))}.",
            "temperature = 0 (cùng đầu vào cho cùng đầu ra, lặp lại được).",
            "Đầu ra phải đúng JSON Schema 3 trường: " + ", ".join(v31.OUTPUT_FIELDS) + ".",
            f"Phiên bản Generator phải là {v31.GENERATOR_VERSION}.",
        ],
        "luat": [dict(luat) for luat in LUAT_AI],
    }


def giai_thich_ma(ma):
    """Giải thích một mã luật, ví dụ 'G3-01' hoặc '[P-03]'."""

    ma = ma.strip().strip("[]").upper()
    luat = _THEO_MA.get(ma)

    if luat is None:
        return f"{ma}: không có trong danh sách luật AI."

    return (f"{luat['ma']} – {luat['ten']} ({luat['nhom']}, hậu quả: {luat['hau_qua']}). "
            f"{luat['kiem_tra']}")


def giai_thich_ket_qua(ly_do):
    """Dịch danh sách lý do của Validator (dạng '[G3-01] ...') sang lời giải thích tiếng Việt."""

    ket_qua = []

    for dong in ly_do:
        match = re.match(r"\s*\[([A-Z0-9]+-\d+)\]", dong)
        ket_qua.append(giai_thich_ma(match.group(1)) if match else dong)

    return ket_qua


def in_luat_ai(out=None):
    """In bảng tổng hợp luật AI, dễ đọc trên terminal."""

    out = out or sys.stdout
    data = tong_hop_luat_ai()

    out.write(f"LUẬT KIỂM SOÁT AI – Validator {data['validator_version']}, "
              f"Ground Truth {data['ground_truth_version']}\n\n")
    out.write(data["vai_tro_ai"] + "\n\nAI KHÔNG ĐƯỢC:\n")
    for dong in data["ai_khong_duoc"]:
        out.write(f"  - {dong}\n")

    out.write("\nĐIỀU KIỆN SINH NỘI DUNG:\n")
    for dong in data["dieu_kien_sinh_noi_dung"]:
        out.write(f"  - {dong}\n")

    out.write("\nTRẠNG THÁI:\n")
    for ten, y_nghia in data["trang_thai"].items():
        out.write(f"  {ten:<7}{y_nghia}\n")
    out.write(f"  {data['nguyen_tac_trang_thai']}\n")

    nhom_truoc = None
    for luat in data["luat"]:
        if luat["nhom"] != nhom_truoc:
            nhom_truoc = luat["nhom"]
            out.write(f"\n== {nhom_truoc} ==\n")
        out.write(f"  [{luat['ma']}] {luat['ten']}  → {luat['hau_qua']}\n")
        out.write(f"         {luat['kiem_tra']}\n")
        if luat["vi_du"]:
            out.write(f"         Ví dụ vi phạm: {luat['vi_du']}\n")


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    if len(sys.argv) > 1:
        for code in sys.argv[1:]:
            print(giai_thich_ma(code))
    else:
        in_luat_ai()
