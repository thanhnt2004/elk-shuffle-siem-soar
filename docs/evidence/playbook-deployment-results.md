# Biên bản triển khai và kiểm thử ngày 24–25/11/2026

> Biên bản giữ mã của ngày chạy. Từ 28/11/2026, mã đang dùng cho SQL Injection/Path Traversal là PB04 (trước đây PB05), Scheduled Task là PB05 (trước đây PB18), Reverse shell là PB06 (trước đây PB16) và đóng gói/tuồn dữ liệu là PB07 (trước đây PB31). Hậu tố Rxx và mã lượt thử trong hồ sơ giữ theo bản ghi gốc.

Bản tóm lược từ báo cáo lab ngày 25/11/2026. Đợt triển khai ghi nhận tám workflow và 16 rule Elastic cho PB02, PB03, PB05, PB15, PB16, PB18, PB23 và PB31. Sáu playbook được chốt là PB02, PB03, PB05, PB16, PB18 và PB31. PB15 và PB23 được giữ từ đợt trước. [Kết quả PB01](../results.md#pb01-r01) thuộc đợt riêng.

## Ứng phó đã qua hậu kiểm

Biên bản đếm trực tiếp bản ghi terminal có `result: success` và `verified: true` trong `datn-soar-results`.

| Playbook | Lượt theo rule | Ứng phó đã hậu kiểm | Chế độ |
| --- | --- | --- | --- |
| PB02 | R02 × 4 | Chặn IP tại Nginx | Tự động |
| PB03 | R04 × 1, R05 × 1 | Chặn IP tại Nginx | Tự động |
| PB05 | R07 × 2, R09 × 1 | Chặn IP tại pfSense WAN | R07 phê duyệt, R09 tự động |
| PB16 | R37 × 6 | Chặn kết nối ra tại pfSense | Tự động |
| PB18 | R16 × 4 | Xuất XML và vô hiệu hóa Scheduled Task | Phê duyệt |
| PB23 | R67 × 2, R68 × 3 | Cô lập host có chọn lọc hoặc khôi phục chính sách audit | R67 phê duyệt, R68 tự động |
| PB31 | R43 × 3 trên Ubuntu, R44 × 3 trên Windows | Cách ly file nén và chặn đích tại pfSense | Phê duyệt |
| **Tổng** | **30** | | |

Biên bản chưa có lượt E2E cho PB15 hoặc cho các rule PB02 R03, PB03 R06 và PB05 R08. Độ bao phủ trong bảng giới hạn ở các rule có bản ghi hậu kiểm.

## Chỉ số OPS3

Bảng dưới dùng các batch ghép được ca thử với alert và kết quả. Các độ trễ tính bằng giây. TP và FP ghi theo số ca dương tính và ca đối chứng của từng batch.

| Batch | TP | FP | MTTD | Trễ SOAR | Chờ duyệt | MTTR | Tự động |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| PB18 R16 | 3/3 | 0/1 | 38,2 | 11,7 | 5,3 | 64,7 | 0% |
| PB16 R37 | 3/3 | 0/2 | 35,1 | 16,4 | — | 41,1 | 100% |
| PB23 R67/R68 | 5/5 | 0/2 | 52,3 | 17,3 | 2,5 | 61,5 | 60% |
| PB31 R44 trên Windows | 3/3 | 0/1 | 42,9 | 18,8 | 3,0 | 62,8 | 0% |
| Web R07 và các ca đối chứng | 1/1 | 0/3 | 26,4 | 15,6 | 17,0 | 69,6 | 0% |

Bảng OPS3 và bảng hậu kiểm sử dụng các tập bản ghi với tiêu chí đếm riêng. Chuỗi EQL có thể bắt đầu trước thời điểm tạo cảnh báo khá lâu. Các lượt dùng cùng một thực thể trong cửa sổ tương quan có thể bị OPS3 đánh dấu ghép mơ hồ. Báo cáo dùng các batch ghép được để tính thời gian và loại các lượt bị gián đoạn do sự cố VM khỏi số liệu chính thức.

## Đối chiếu minh chứng

- Tra lượt thử trong `datn-tests` và bản ghi kết quả trong `datn-soar-results`. Ghép lịch sử Shuffle bằng `execution_id` và kiểm tra cảnh báo bằng `alert_id`.
- Tìm số liệu OPS3 trong `datn-metrics` theo `batch_id` và `schema_version: 2`.
- PB18 ghi nhận XML của task trước khi vô hiệu hóa và hậu kiểm trạng thái `Disabled`. PB23 R67 ghi nhận kết nối mới bị chặn trong khi log Windows vẫn tiếp tục về ELK.

[Minh chứng PB16 và PB31](pb06-pb07-response-verification.md).
