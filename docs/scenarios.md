# Kịch bản giám sát

Bảng mô tả tín hiệu cần quan sát và nhánh xử lý trong môi trường lab.

| Playbook | Nguồn quan sát | Tín hiệu | Xử lý theo tài liệu |
| --- | --- | --- | --- |
| PB01 - Dò quét cổng | pfSense firewall | Một nguồn chạm nhiều cổng bị chặn ở WAN | Thông báo Telegram |
| PB02 - Quét lỗ hổng và dò tìm nội dung Web | Nginx | Nhiều phản hồi 404 hoặc user-agent đã được rule nhận diện | Chặn IP tại Nginx có thời hạn; kiểm tra trạng thái chặn |
| PB03 - Tấn công mật khẩu | Log xác thực web | Mẫu đăng nhập thất bại bất thường hoặc đăng nhập thành công sau nhiều lượt sai | Chặn IP tại Nginx theo rule; thông báo và hậu kiểm |
| PB04 - Khai thác ứng dụng Web qua SQL Injection và Path Traversal | Nginx | Dấu hiệu khai thác ứng dụng web nhìn thấy qua log HTTP | Phê duyệt hoặc chặn tại pfSense tùy rule; hậu kiểm |
| PB05 - Tạo tác vụ theo lịch trên Windows | Windows Security | Tạo Scheduled Task đáng nghi | Phê duyệt, vô hiệu hóa task và lưu bằng chứng cấu hình |
| PB06 - Reverse shell trên Linux | Linux audit và pfSense | Dấu hiệu phiên shell bất thường | Tự động chặn kết nối ra tại pfSense, đối chiếu log firewall |
| PB07 - Đóng gói và tuồn dữ liệu | Linux audit hoặc Windows PowerShell | Tương quan dấu hiệu đóng gói dữ liệu và kết nối ra | Phê duyệt một lần, chọn nhánh theo hệ điều hành, cách ly file nén và chặn đích tại pfSense |
| PB15 | Windows và Sysmon | Chuỗi kết nối mạng và tạo file, hoặc hành vi tải file đáng nghi | Phê duyệt, cách ly file và kiểm tra chặn kết nối ra; còn thiếu biên bản E2E |
| PB23 | Windows Event Log và Security | Xóa nhật ký hoặc thay đổi chính sách audit | Cô lập host có phê duyệt hoặc khôi phục audit theo rule |

Xem [kết quả](results.md) và [bảng ATT&CK](mitre-attack-coverage.md).
