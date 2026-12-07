# Kết quả 31 ca kiểm thử PB01–PB07

Trong đợt thực nghiệm ngày 06–07/12/2026, Elastic phát hiện đúng quy tắc đích ở 28/28 ca đơn lẻ và 11/11 chặng thuộc 3 ca chuỗi. Mỗi chuỗi được tính là một ca. Bộ này chỉ có ca dương tính nên không dùng để tính tỷ lệ cảnh báo sai.

## 28 ca đơn lẻ

Mỗi playbook có bốn ca. Cả 20 ca cần thông báo hoặc thực hiện hành động đều kết thúc `success` và có hậu kiểm. Tám ca PB06 và PB07 kết thúc `no_action` đúng thiết kế. Với PB01, hậu kiểm xác nhận Telegram đã nhận thông báo.

| Playbook | Mã ca | Hành vi kiểm thử | Kỹ thuật ATT&CK | Quy tắc phát hiện | Kết quả xử lý | Phát hiện (giây) | Xử lý (giây) |
| --- | --- | --- | --- | --- | --- | ---: | ---: |
| PB01 | PB01-01 | Quét 24 cổng | T1046 | R01 | Thông báo | 75,30 | 66,87 |
| PB01 | PB01-02 | Quét 40 cổng | T1046 | R01 | Thông báo | 47,30 | 37,29 |
| PB01 | PB01-03 | Quét 60 cổng trong hai đợt | T1046 | R01 | Thông báo | 75,18 | 65,93 |
| PB01 | PB01-04 | Quét 30 cổng | T1046 | R01 | Thông báo | 47,12 | 38,59 |
| PB02 | WEB-01 | Nhận diện trình quét Nikto | T1595.002 | R03 | Chặn IP tại Nginx | 21,19 | 99,06 |
| PB02 | WEB-02 | Dò nội dung gây nhiều phản hồi 404 | T1595.003 | R02 | Chặn IP tại Nginx | 33,21 | 96,86 |
| PB02 | WEB-03 | Dò đường dẫn và tham số | T1595.003 | R02 | Chặn IP tại Nginx | 18,09 | 72,37 |
| PB02 | WEB-04 | Nhận diện trình quét qua User-Agent | T1595.002 | R03 | Chặn IP tại Nginx | 19,27 | 72,69 |
| PB03 | WEB-05 | Nhiều tài khoản đăng nhập thất bại | T1110.003 | R04 | Chặn IP tại Nginx | 13,34 | 51,08 |
| PB03 | WEB-06 | Thử thông tin đăng nhập trên nhiều tài khoản | T1110.004 | R05 | Chặn IP tại Nginx | 22,22 | 107,37 |
| PB03 | WEB-07 | Đăng nhập thành công sau 5 lần sai | T1110.001 | R06 | Chặn IP tại Nginx | EQL | 48,58 |
| PB03 | WEB-08 | Đăng nhập thành công sau 6 lần sai | T1110.001 | R06 | Chặn IP tại Nginx | EQL | 36,49 |
| PB04 | WEB-09 | Dấu hiệu SQL injection ở chức năng tìm kiếm | T1190 | R08 | Chặn IP tại pfSense | EQL | 122,56 |
| PB04 | WEB-10 | Dấu hiệu truy cập vượt thư mục khi tải tệp | T1190 | R09 | Chặn IP tại pfSense | 37,42 | 64,29 |
| PB04 | WEB-11 | Dấu hiệu SQL injection cần phê duyệt | T1190 | R07 | Duyệt, chặn IP tại pfSense | 19,51 | 109,49 |
| PB04 | WEB-12 | Mẫu khai thác từ địa chỉ nguồn khác | T1190 | R07 | Duyệt, chặn IP tại pfSense | 19,51 | 96,56 |
| PB05 | ART-09 | Tạo tác vụ Windows chạy một lần | T1053.005 | R16 | Duyệt, vô hiệu hóa tác vụ | 52,19 | 162,82 |
| PB05 | ART-10 | Tạo tác vụ Windows chạy hằng ngày | T1053.005 | R16 | Duyệt, vô hiệu hóa tác vụ | 67,08 | 73,02 |
| PB05 | ART-11 | Tạo tác vụ Windows chạy một lần | T1053.005 | R16 | Duyệt, vô hiệu hóa tác vụ | 33,53 | 77,55 |
| PB05 | ART-12 | Tạo tác vụ Windows chạy hằng ngày | T1053.005 | R16 | Duyệt, vô hiệu hóa tác vụ | 64,02 | 205,72 |
| PB06 | ART-01 | Dấu hiệu reverse shell trên Linux | T1059.004 (Python socket) | R37 | no_action (không có C2) | 92,06 | 25,00 |
| PB06 | ART-02 | Dấu hiệu reverse shell trên Linux | T1059.004 (pty.spawn) | R37 | no_action (không có C2) | 47,33 | 31,13 |
| PB06 | ART-03 | Dấu hiệu reverse shell trên Linux | T1059.004 (mkfifo) | R37 | no_action (không có C2) | 8,66 | 31,76 |
| PB06 | ART-04 | Dấu hiệu reverse shell trên Linux | T1059.004 (Perl socket) | R37 | no_action (không có C2) | 28,30 | 32,45 |
| PB07 | ART-05 | Đóng gói và truyền qua loopback trên Linux | T1560.001, T1048.003 (tar, curl) | R43 | no_action (đích loopback) | EQL | 31,08 |
| PB07 | ART-06 | Đóng gói và truyền qua loopback trên Linux | T1560.001, T1048.003 (gzip, wget) | R43 | no_action (đích loopback) | EQL | 123,28 |
| PB07 | ART-07 | Đóng gói và truyền qua loopback trên Windows | T1560.001, T1041 | R44 | no_action (đích loopback) | EQL | 32,69 |
| PB07 | ART-08 | Đóng gói và truyền qua loopback trên Windows | T1560.001, T1041 | R44 | no_action (đích loopback) | EQL | 29,83 |

Thời gian phát hiện của PB01 tính từ kết nối quét đầu tiên. Ký hiệu EQL đánh dấu các quy tắc tương quan có độ trễ ghi nhận gần 0 do cách Elastic gán thời điểm sự kiện. Chương 3 loại các giá trị này khi đánh giá độ trễ phát hiện. Với các hàng `no_action`, thời gian xử lý kết thúc khi playbook quyết định dừng. Với các hàng cần phê duyệt, thời gian xử lý bao gồm cả thời gian chờ.

## 3 ca chuỗi

| Mã ca | Chặng | Playbook | Quy tắc phát hiện | Số cảnh báo đích | Kết quả xử lý |
| --- | ---: | --- | --- | ---: | --- |
| KC-1 | 1 | PB03 | R04 | 1 | `success` |
| KC-1 | 2 | PB04 | R08 | 1 | `success` |
| KC-1 | 3 | PB06 | R37 | 1 | `no_action` |
| KC-1 | 4 | PB05 | R16 | 1 | `success` |
| KC-1 | 5 | PB07 | R43 | 1 | `success` |
| KC-2 | 1 | PB01 | R01 | 1 | `success` |
| KC-2 | 2 | PB04 | R08 | 1 | `success` |
| KC-2 | 3 | PB07 | R43 | 1 | `no_action` |
| KC-3 | 1 | PB06 | R37 | 1 | `no_action` |
| KC-3 | 2 | PB05 | R16 | 1 | `denied` |
| KC-3 | 3 | PB07 | R44 | 1 | `no_action` |

- **KC-1 (5/5 chặng)** dùng lần chạy lại ngày 07/12. Bốn chặng ứng phó thành công. R37 dừng vì chưa xác định được đích C2. Ở R43, hậu kiểm xác nhận pfSense đã chặn kết nối ra. Tệp nén đã được công cụ thử tự xóa nên lần chạy này chưa chứng minh được thao tác cách ly tệp.
- **KC-2 (3/3 chặng)** hoàn tất tự động. R01 gửi thông báo, R08 chặn truy cập và R43 dừng ở nhánh `no_action` do đích là loopback.
- **KC-3 (3/3 chặng)** có cảnh báo ở cả ba chặng. Yêu cầu phê duyệt của R16 hết hạn, nên kết quả là `denied` và tác vụ Windows chưa được vô hiệu hóa.

Số liệu lấy từ bảng chấm 28 ca đơn lẻ, biên bản ba chuỗi và các bảng kết quả ở Chương 3 của đồ án. Bốn giá trị thời gian phát hiện PB01 dùng mốc đã hiệu chỉnh trong Chương 3.
