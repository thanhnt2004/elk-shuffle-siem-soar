# Minh chứng PB16 và PB31

> Biên bản giữ mã của ngày chạy. Từ 28/11/2026, mã đang dùng cho SQL Injection/Path Traversal là PB04 (trước đây PB05), Scheduled Task là PB05 (trước đây PB18), Reverse shell là PB06 (trước đây PB16) và đóng gói/tuồn dữ liệu là PB07 (trước đây PB31). Hậu tố Rxx và mã lượt thử trong hồ sơ giữ theo bản ghi gốc.

| Playbook | Nguồn và rule | Hậu kiểm ghi trong biên bản |
| --- | --- | --- |
| PB16 | Linux auditd, R37 | Sau khi kích hoạt chặn egress, log firewall pfSense ghi gói SYN bị chặn. Biên bản đếm 6 lượt ứng phó qua hậu kiểm. |
| PB31 Ubuntu | Linux auditd, R43 | Sau khi phê duyệt, workflow cách ly file nén và kiểm tra chặn đích tại pfSense. Biên bản đếm 3 lượt qua hậu kiểm. |
| PB31 Windows | Windows PowerShell, R44 | Hậu kiểm ghi file nén vắng ở đường dẫn ban đầu và đích đã có trong bảng chặn đang hoạt động. Biên bản đếm 3 lượt qua hậu kiểm. |

PB16 giới hạn ở việc cắt kết nối mạng. Tiến trình trên Ubuntu và trạng thái tài khoản cần xử lý riêng. Lab xác nhận hiệu quả chặn bằng log firewall.

PB31 dùng một bước phê duyệt chung trước khi rẽ nhánh. Với R43, các lượt gần nhau trên cùng máy có thể bị ghép chéo trong cửa sổ EQL. Biên bản xác nhận ba lượt ứng phó qua hậu kiểm trên Ubuntu và để phần thời gian chuẩn của R43 cho đợt đo riêng.

[Biên bản tổng hợp và chỉ số OPS3](playbook-deployment-results.md).
