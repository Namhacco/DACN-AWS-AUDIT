/**
 * Bản dịch tiếng Việt cho văn bản tiếng Anh của Ground Truth 3.0 và Risk Model.
 *
 * Chỉ dùng ở tầng hiển thị: file ground_truth/*.json và audit/risk_*.py thuộc
 * Algorithm Registry (có fingerprint) nên KHÔNG được sửa trực tiếp. Chuỗi không
 * có trong từ điển được giữ nguyên văn.
 */
(function () {

    const TEXT = {
        // Tên quy tắc
        "SSH public exposure": "SSH mở ra Internet",
        "RDP public exposure": "RDP mở ra Internet",
        "Unrestricted inbound traffic": "Cho phép mọi lưu lượng đi vào",
        "MySQL public exposure": "MySQL mở ra Internet",
        "PostgreSQL public exposure": "PostgreSQL mở ra Internet",
        "SQL Server public exposure": "SQL Server mở ra Internet",
        "Public HTTP service": "Dịch vụ HTTP công khai",
        "Public HTTPS service": "Dịch vụ HTTPS công khai",
        "Unrestricted outbound traffic": "Cho phép mọi lưu lượng đi ra",

        // Mục tiêu bảo mật
        "Restrict remote administration access": "Giới hạn truy cập quản trị từ xa",
        "Restrict remote desktop access": "Giới hạn truy cập Remote Desktop",
        "Enforce least privilege for inbound traffic": "Áp dụng đặc quyền tối thiểu cho lưu lượng đi vào",
        "Restrict MySQL database access": "Giới hạn truy cập cơ sở dữ liệu MySQL",
        "Restrict PostgreSQL database access": "Giới hạn truy cập cơ sở dữ liệu PostgreSQL",
        "Restrict Microsoft SQL Server access": "Giới hạn truy cập Microsoft SQL Server",
        "Review public HTTP exposure": "Rà soát việc mở HTTP ra Internet",
        "Review public HTTPS exposure": "Rà soát việc mở HTTPS ra Internet",
        "Review outbound access using least privilege": "Rà soát lưu lượng đi ra theo đặc quyền tối thiểu",

        // Ảnh hưởng tiềm tàng
        "Unauthorized remote administration or credential attacks if the service is reachable":
            "Bị quản trị từ xa trái phép hoặc bị dò mật khẩu nếu dịch vụ truy cập được từ Internet",
        "Unauthorized remote desktop access if the service is reachable":
            "Bị truy cập Remote Desktop trái phép nếu dịch vụ truy cập được từ Internet",
        "Exposure of unnecessary network services if reachable":
            "Lộ các dịch vụ mạng không cần thiết nếu truy cập được từ Internet",
        "Unauthorized database access or data exposure if reachable":
            "Bị truy cập cơ sở dữ liệu trái phép hoặc lộ dữ liệu nếu truy cập được từ Internet",
        "Unencrypted communication if sensitive data is transmitted over HTTP":
            "Dữ liệu truyền không mã hóa nếu thông tin nhạy cảm đi qua HTTP",
        "Potential exposure if TLS or application security is incorrectly configured":
            "Có thể bị lộ nếu TLS hoặc bảo mật ứng dụng cấu hình sai",
        "Unnecessary external connectivity or potential data exfiltration if a workload is compromised":
            "Kết nối ra ngoài không cần thiết, có thể bị dùng để đưa dữ liệu ra ngoài nếu máy chủ bị chiếm quyền",

        // Phương án khắc phục
        "Identify authorized administration sources": "Xác định các nguồn được phép quản trị",
        "Restrict TCP port 22 to approved sources": "Chỉ mở TCP 22 cho các nguồn đã được duyệt",
        "Consider VPN or AWS Systems Manager Session Manager where supported":
            "Cân nhắc dùng VPN hoặc AWS Systems Manager Session Manager nếu hỗ trợ",
        "Identify authorized administration networks": "Xác định các mạng được phép quản trị",
        "Restrict TCP port 3389 to approved sources": "Chỉ mở TCP 3389 cho các nguồn đã được duyệt",
        "Consider private access through VPN": "Cân nhắc truy cập nội bộ qua VPN",
        "Identify required inbound services": "Xác định các dịch vụ thật sự cần nhận kết nối vào",
        "Replace unrestricted inbound rules": "Thay các rule inbound mở hoàn toàn",
        "Allow only required protocols, ports and sources": "Chỉ cho phép giao thức, cổng và nguồn cần thiết",
        "Identify trusted application sources": "Xác định các nguồn ứng dụng tin cậy",
        "Restrict TCP port 3306": "Giới hạn TCP 3306",
        "Use trusted security group references where applicable":
            "Dùng tham chiếu tới Security Group tin cậy khi có thể",
        "Restrict TCP port 5432": "Giới hạn TCP 5432",
        "Restrict TCP port 1433": "Giới hạn TCP 1433",
        "Confirm the business requirement for public HTTP": "Xác nhận nhu cầu nghiệp vụ cần mở HTTP công khai",
        "Prefer HTTPS for sensitive communication": "Ưu tiên HTTPS cho dữ liệu nhạy cảm",
        "Review HTTP to HTTPS redirection": "Kiểm tra chuyển hướng HTTP sang HTTPS",
        "Confirm the business requirement for public HTTPS": "Xác nhận nhu cầu nghiệp vụ cần mở HTTPS công khai",
        "Review TLS configuration": "Rà soát cấu hình TLS",
        "Verify certificate validity": "Kiểm tra chứng chỉ còn hiệu lực",
        "Identify required outbound connections": "Xác định các kết nối đi ra thật sự cần thiết",
        "Review destination and protocol requirements": "Rà soát yêu cầu về đích đến và giao thức",
        "Restrict outbound access where operationally feasible":
            "Giới hạn lưu lượng đi ra khi vận hành cho phép",

        // Tiêu chí tái kiểm toán
        "Confirm the matching unrestricted permission is removed or restricted":
            "Xác nhận rule mở hoàn toàn đã bị gỡ hoặc đã được giới hạn",
        "Check that required legitimate access remains available":
            "Kiểm tra các truy cập hợp lệ cần thiết vẫn hoạt động",
        "Run a new audit and compare findings": "Chạy kiểm toán mới và so sánh kết quả",
        "Review and document the operational requirement": "Rà soát và ghi lại yêu cầu vận hành",
        "Verify the relevant configuration after any approved changes":
            "Kiểm tra lại cấu hình liên quan sau mỗi thay đổi đã được duyệt",

        // Giới hạn đánh giá
        "Internal project scoring model": "Mô hình chấm điểm nội bộ của đồ án",
        "Not a CVSS score": "Không phải điểm CVSS",
        "Not an attack probability": "Không phải xác suất bị tấn công",
        "Actual reachability is not assessed": "Chưa đánh giá khả năng truy cập thực tế",
        "Actual business impact is not assessed": "Chưa đánh giá ảnh hưởng nghiệp vụ thực tế",
        "Security group configuration assessment only": "Chỉ đánh giá cấu hình Security Group",
        "Matches unrestricted IPv4 or IPv6 CIDRs": "Chỉ xét dải CIDR IPv4 hoặc IPv6 mở hoàn toàn",
        "Does not establish actual network reachability": "Không chứng minh được khả năng truy cập mạng thực tế",
        "Does not establish successful exploitation": "Không chứng minh được việc khai thác thành công",
        "Does not measure actual business impact": "Không đo ảnh hưởng nghiệp vụ thực tế",

        // Lý do chấm điểm và phân loại
        "Public exposure adjusted by service policy": "Mức phơi nhiễm theo chính sách dịch vụ",
        "Project service sensitivity policy": "Theo chính sách độ nhạy cảm dịch vụ của đồ án",
        "Traffic direction adjusted by service policy": "Chiều lưu lượng theo chính sách dịch vụ",
        "All protocols": "Mọi giao thức",
        "Multiple ports": "Dải nhiều cổng",
        "Single port": "Một cổng",
        "Remote administration permission": "Quyền quản trị từ xa",
        "Operational context must be assessed": "Cần đánh giá thêm ngữ cảnh vận hành",
        "Matched configuration risk criteria": "Khớp tiêu chí rủi ro cấu hình",
        "REVIEW": "Cần xem xét ngữ cảnh",
        "RULE_MATCHED": "Khớp quy tắc",
        "PROVISIONAL": "Sơ bộ (theo quy tắc, chưa xét ngữ cảnh)"
    };

    function translate(value) {

        if (typeof value !== "string") {
            return value;
        }

        return Object.prototype.hasOwnProperty.call(TEXT, value)
            ? TEXT[value]
            : value;
    }

    window.ViText = Object.freeze({ translate });
})();
