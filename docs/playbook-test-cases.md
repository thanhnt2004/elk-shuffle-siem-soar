# Danh mục 300 ca kiểm thử PB01–PB07

Bộ kiểm thử gồm 234 ca đánh giá rule và chất lượng dữ liệu, cùng 66 ca kiểm tra workflow và hậu kiểm. Các bảng dưới đây mô tả ca dự kiến. Xem [kết quả đã có minh chứng](results.md) để tra số lượt đã chạy.

| Playbook | Tín hiệu | Rule | Phát hiện và dữ liệu (D+C+Q) | Workflow (WF) | Tổng |
|---|---|---|---:|---:|---:|
| [PB01](#pb01) | Dò quét cổng | R01 | 18 | 9 | 27 |
| [PB02](#pb02) | Quét lỗ hổng và dò tìm nội dung Web | R02/R03 | 36 | 9 | 45 |
| [PB03](#pb03) | Tấn công mật khẩu | R04/R05/R06 | 54 | 9 | 63 |
| [PB04](#pb04) | Khai thác ứng dụng Web qua SQL Injection và Path Traversal | R07/R08/R09 | 54 | 9 | 63 |
| [PB05](#pb05) | Tạo tác vụ theo lịch trên Windows | R16 | 18 | 9 | 27 |
| [PB06](#pb06) | Reverse shell trên Linux | R37 | 18 | 9 | 27 |
| [PB07](#pb07) | Đóng gói và tuồn dữ liệu | R43/R44 | 36 | 12 | 48 |
| **Tổng** | 7 playbook | 13 rule | **234** | **66** | **300** |

## PB01

| Mã ca | Nhóm | Tình huống kiểm thử |
| --- | --- | --- |
| PB01-R01-D01 | Phát hiện | Một nguồn có đúng 20 cổng đích duy nhất trong log WAN block |
| PB01-R01-D02 | Phát hiện | Cùng nguồn có 21 cổng đích và 5 bản ghi lặp cổng |
| PB01-R01-D03 | Phát hiện | Hai nguồn độc lập, mỗi nguồn đúng 20 cổng, kiểm alert cho từng nhóm |
| PB01-R01-D04 | Phát hiện | Cùng nguồn xen log LAN nhưng vẫn có đủ 20 cổng WAN block |
| PB01-R01-D05 | Phát hiện | Cùng nguồn có 19 cổng ở đầu cửa sổ và cổng thứ 20 trước mốc chốt 1 giây |
| PB01-R01-D06 | Phát hiện | 20 cổng WAN block, xen hoạt động WAN pass đến một cổng đã có |
| PB01-R01-C01 | Đối chứng | 19 cổng WAN block và 10 bản ghi WAN pass |
| PB01-R01-C02 | Đối chứng | 40 bản ghi WAN block cùng một cổng |
| PB01-R01-C03 | Đối chứng | Hai IP có 10 cổng mỗi IP |
| PB01-R01-C04 | Đối chứng | Đủ 20 cổng nhưng toàn bộ sự kiện là LAN block |
| PB01-R01-C05 | Đối chứng | 19 cổng nằm trong lookback, cổng còn lại nằm trước lookback |
| PB01-R01-C06 | Đối chứng | Đợt kiểm kê được phép có 22 cổng WAN block |
| PB01-R01-Q01 | Chất lượng dữ liệu | Bỏ source.ip ở bản ghi cổng thứ 20 |
| PB01-R01-Q02 | Chất lượng dữ liệu | Bỏ destination.port ở bản ghi thứ 20 |
| PB01-R01-Q03 | Chất lượng dữ liệu | Giá trị destination.port không đọc được ở đầu ingest |
| PB01-R01-Q04 | Chất lượng dữ liệu | Bản ghi thứ 20 thiếu observer.ingress.zone |
| PB01-R01-Q05 | Chất lượng dữ liệu | Phát lại một event trùng cả ID và cổng trong tập 19 cổng |
| PB01-R01-Q06 | Chất lượng dữ liệu | Bản ghi thứ 20 đến sau lần chạy rule nhưng còn trong lookback lần kế tiếp |
| PB01-WF-01 | Workflow và hậu kiểm | R01 đủ 20 cổng |
| PB01-WF-02 | Workflow và hậu kiểm | R01 có 21 cổng và 26 event |
| PB01-WF-03 | Workflow và hậu kiểm | Hai nguồn thử độc lập |
| PB01-WF-06 | Workflow và hậu kiểm | Một ca đối chứng hợp lệ |
| PB01-WF-07 | Workflow và hậu kiểm | Nguồn thử có allowlist còn hạn |
| PB01-WF-09 | Workflow và hậu kiểm | Fixture alert thiếu IP |
| PB01-WF-11 | Workflow và hậu kiểm | Gửi lại đúng một alert ID đã hoàn tất |
| PB01-WF-13 | Workflow và hậu kiểm | Telegram QA từ chối gửi |
| PB01-WF-16 | Workflow và hậu kiểm | QA Elasticsearch lỗi khi ghi terminal |

## PB02

| Mã ca | Nhóm | Tình huống kiểm thử |
| --- | --- | --- |
| PB02-R02-D01 | Phát hiện | Cùng IP có đúng 30 phản hồi 404, mỗi bản ghi có ID riêng |
| PB02-R02-D02 | Phát hiện | 31 phản hồi 404 cùng URL với 31 ID riêng |
| PB02-R02-D03 | Phát hiện | 30 phản hồi 404 trên 30 URL khác nhau, cùng IP |
| PB02-R02-D04 | Phát hiện | Hai nguồn có đủ 30 phản hồi riêng, kiểm kết quả theo từng IP |
| PB02-R02-D05 | Phát hiện | 30 phản hồi 404 xen 5 phản hồi 200 trên cùng IP |
| PB02-R02-D06 | Phát hiện | Phản hồi 404 thứ 30 nằm ngay trong lookback khi đánh giá |
| PB02-R02-C01 | Đối chứng | 29 phản hồi 404 và một 403 cùng IP |
| PB02-R02-C02 | Đối chứng | Hai IP có 15 phản hồi 404 mỗi IP |
| PB02-R02-C03 | Đối chứng | 30 phản hồi 200 từ Nginx |
| PB02-R02-C04 | Đối chứng | 30 phản hồi 404 thuộc dataset khác nginx.access |
| PB02-R02-C05 | Đối chứng | 29 phản hồi 404 trong lookback, phản hồi còn lại trước lookback |
| PB02-R02-C06 | Đối chứng | Kiểm tra liên kết định kỳ hợp lệ có 30 phản hồi 404 |
| PB02-R02-Q01 | Chất lượng dữ liệu | Bỏ source.ip ở một trong 30 bản ghi |
| PB02-R02-Q02 | Chất lượng dữ liệu | Một status_code vắng sau chuẩn hóa |
| PB02-R02-Q03 | Chất lượng dữ liệu | Một status_code có kiểu dữ liệu đầu vào sai |
| PB02-R02-Q04 | Chất lượng dữ liệu | Kiểm chênh lệch 30 log dự kiến và 29 log nhận |
| PB02-R02-Q05 | Chất lượng dữ liệu | Phát lại cùng một ID trong tập 29 với cơ chế ghi đè đang cấu hình |
| PB02-R02-Q06 | Chất lượng dữ liệu | Bản ghi thứ 30 ingest muộn nhưng còn lookback |
| PB02-R03-D01 | Phát hiện | User-Agent fixture khớp tập nhận diện |
| PB02-R03-D02 | Phát hiện | Một User-Agent thuộc họ nhận diện thứ hai, phản hồi 200 |
| PB02-R03-D03 | Phát hiện | Mẫu lưu trữ có biến thể chữ hoa đã được liệt kê, phản hồi 403 |
| PB02-R03-D04 | Phát hiện | User-Agent fixture có phần nhận diện ở giữa |
| PB02-R03-D05 | Phát hiện | Hai IP có User-Agent khớp, kiểm alert cho từng nhóm |
| PB02-R03-D06 | Phát hiện | Một User-Agent khớp xen nhiều User-Agent trình duyệt bình thường từ cùng IP |
| PB02-R03-C01 | Đối chứng | User-Agent trình duyệt thông thường |
| PB02-R03-C02 | Đối chứng | Chuỗi nhận diện chỉ nằm trong URL |
| PB02-R03-C03 | Đối chứng | Bản ghi có User-Agent khớp nhưng dataset khác nginx.access |
| PB02-R03-C04 | Đối chứng | User-Agent của công cụ nội bộ không thuộc tập nhận diện |
| PB02-R03-C05 | Đối chứng | Một bản ghi khớp nằm trước lookback đánh giá |
| PB02-R03-C06 | Đối chứng | Phiên rà soát hợp lệ có User-Agent khớp chữ ký |
| PB02-R03-Q01 | Chất lượng dữ liệu | Bỏ user_agent.original trên mẫu khớp |
| PB02-R03-Q02 | Chất lượng dữ liệu | Giữ user_agent.original và bỏ source.ip |
| PB02-R03-Q03 | Chất lượng dữ liệu | Giữ User-Agent ở raw nhưng field đã chuẩn hóa rỗng |
| PB02-R03-Q04 | Chất lượng dữ liệu | User-Agent có chữ tiếng Việt ở ngoài chuỗi nhận diện |
| PB02-R03-Q05 | Chất lượng dữ liệu | Đưa hai bản ghi trùng nội dung nhưng ID riêng |
| PB02-R03-Q06 | Chất lượng dữ liệu | User-Agent khớp đến sau lịch chạy trước |
| PB02-WF-01 | Workflow và hậu kiểm | R02 dương tính từ IP thử |
| PB02-WF-02 | Workflow và hậu kiểm | R03 dương tính từ IP thử khác |
| PB02-WF-05 | Workflow và hậu kiểm | Probe HTTP vô hại trước/sau khi chặn |
| PB02-WF-07 | Workflow và hậu kiểm | IP thử trong allowlist |
| PB02-WF-08 | Workflow và hậu kiểm | Alert thiếu source.ip |
| PB02-WF-10 | Workflow và hậu kiểm | Phát lại cùng alert ID |
| PB02-WF-13 | Workflow và hậu kiểm | QA responder không truy cập được |
| PB02-WF-14 | Workflow và hậu kiểm | QA responder báo hoàn tất nhưng Nginx test không tìm thấy IP |
| PB02-WF-16 | Workflow và hậu kiểm | Mục deny hết TTL 1800 giây theo cấu hình hiện có |

## PB03

| Mã ca | Nhóm | Tình huống kiểm thử |
| --- | --- | --- |
| PB03-R04-D01 | Phát hiện | Đúng 5 tên khác nhau có failure từ một IP |
| PB03-R04-D02 | Phát hiện | 6 tên failure và nhiều log lặp tên, chung IP |
| PB03-R04-D03 | Phát hiện | 5 tên failure có cookie, còn đủ điều kiện R04 |
| PB03-R04-D04 | Phát hiện | 5 tên failure có User-Agent thông thường, xác nhận R04 độc lập với R05 |
| PB03-R04-D05 | Phát hiện | Hai nguồn có mỗi nguồn 5 tên khác nhau, xác minh từng IP |
| PB03-R04-D06 | Phát hiện | Cùng IP có 5 tên failure và thêm một success có tên khác |
| PB03-R04-C01 | Đối chứng | 4 tên failure, dù tổng số sự kiện vượt 5 |
| PB03-R04-C02 | Đối chứng | 5 tên phân tán, từng nguồn dưới 5 |
| PB03-R04-C03 | Đối chứng | 4 tên failure và một tên chỉ success |
| PB03-R04-C04 | Đối chứng | 5 lần failure của một tên duy nhất |
| PB03-R04-C05 | Đối chứng | Tên failure thứ 5 nằm trước lookback |
| PB03-R04-C06 | Đối chứng | Kiểm thử xác thực được phép có 5 tên failure cùng nguồn |
| PB03-R04-Q01 | Chất lượng dữ liệu | Bỏ user.name của failure thứ 5 |
| PB03-R04-Q02 | Chất lượng dữ liệu | Bỏ source.ip ở failure thứ 5 |
| PB03-R04-Q03 | Chất lượng dữ liệu | Thiếu event.outcome ở sự kiện thứ 5 |
| PB03-R04-Q04 | Chất lượng dữ liệu | Giữ failure nhưng event.category rỗng |
| PB03-R04-Q05 | Chất lượng dữ liệu | Từ một tên mẫu tạo bản ghi lặp cùng user.name |
| PB03-R04-Q06 | Chất lượng dữ liệu | Event thứ 5 đến trễ sau một vòng nhưng còn trong lookback |
| PB03-R05-D01 | Phát hiện | 10 tên failure, tất cả cờ cookie=false |
| PB03-R05-D02 | Phát hiện | 10 tên failure có cookie, User-Agent khớp theo corpus |
| PB03-R05-D03 | Phát hiện | 5 tên thỏa nhánh cookie và 5 tên thỏa nhánh User-Agent, chung IP |
| PB03-R05-D04 | Phát hiện | 10 tên failure và thêm log lặp một tên đủ điều kiện |
| PB03-R05-D05 | Phát hiện | 10 tên khớp xen các bản ghi có cookie và User-Agent thông thường |
| PB03-R05-D06 | Phát hiện | Hai IP có mỗi IP 10 tên đủ điều kiện, kiểm từng nhóm |
| PB03-R05-C01 | Đối chứng | 10 tên failure đều có cookie và User-Agent thông thường |
| PB03-R05-C02 | Đối chứng | 9 tên đủ điều kiện và một tên failure có ngữ cảnh trình duyệt thường |
| PB03-R05-C03 | Đối chứng | Nhiều failure từ 4 tên duy nhất, có dấu hiệu tự động |
| PB03-R05-C04 | Đối chứng | 10 tên đủ điều kiện phân tán ở hai IP |
| PB03-R05-C05 | Đối chứng | Log thứ 10 thỏa dấu hiệu nhưng outcome success |
| PB03-R05-C06 | Đối chứng | Đợt kiểm thử xác thực đã duyệt có 10 tên failure và cờ cookie=false |
| PB03-R05-Q01 | Chất lượng dữ liệu | Xóa cờ cookie ở log thứ 10 và giữ User-Agent khớp |
| PB03-R05-Q02 | Chất lượng dữ liệu | Xóa User-Agent ở log thứ 10 nhưng giữ cookie=false |
| PB03-R05-Q03 | Chất lượng dữ liệu | Bỏ cả hai dấu hiệu ở log thứ 10 |
| PB03-R05-Q04 | Chất lượng dữ liệu | Bỏ user.name tại log thứ 10 |
| PB03-R05-Q05 | Chất lượng dữ liệu | Bỏ source.ip ở log thứ 10 |
| PB03-R05-Q06 | Chất lượng dữ liệu | Dùng giá trị cookie từ log nguồn có kiểu khác mapping dự kiến |
| PB03-R06-D01 | Phát hiện | 5 failure rồi một success từ cùng IP và cùng tên |
| PB03-R06-D02 | Phát hiện | 5 failure cùng IP ở nhiều tên rồi một success từ cùng IP, rule ghép theo IP |
| PB03-R06-D03 | Phát hiện | Tập đúng chuỗi xen log đăng nhập của IP đối chứng |
| PB03-R06-D04 | Phát hiện | 6 failure trước một success trong cửa sổ, kiểm alert đúng nguồn |
| PB03-R06-D05 | Phát hiện | Chuỗi cách nhau 9 phút 59 giây từ failure đầu đến success |
| PB03-R06-D06 | Phát hiện | Hai IP độc lập đều có chuỗi hợp lệ, ghép alert với từng nguồn |
| PB03-R06-C01 | Đối chứng | 5 failure, không có success |
| PB03-R06-C02 | Đối chứng | 4 failure rồi success |
| PB03-R06-C03 | Đối chứng | Success có timestamp đứng trước 5 failure |
| PB03-R06-C04 | Đối chứng | 5 failure ở IP A và success ở IP B |
| PB03-R06-C05 | Đối chứng | Chuỗi trong corpus tổng hợp có mốc sau cách mốc đầu 10 phút 1 giây |
| PB03-R06-C06 | Đối chứng | IP NAT dùng chung có chuỗi trùng từ nhiều phiên hợp lệ |
| PB03-R06-Q01 | Chất lượng dữ liệu | Xóa source.ip ở success |
| PB03-R06-Q02 | Chất lượng dữ liệu | Bỏ outcome ở một trong đúng 5 failure |
| PB03-R06-Q03 | Chất lượng dữ liệu | Bỏ event.category ở success |
| PB03-R06-Q04 | Chất lượng dữ liệu | Đổi thứ tự đến Elasticsearch nhưng giữ timestamp hợp lệ |
| PB03-R06-Q05 | Chất lượng dữ liệu | Success đến trễ nhưng còn lookback và vẫn nằm trong maxspan |
| PB03-R06-Q06 | Chất lượng dữ liệu | Cho hai bước có timestamp đồng hạng |
| PB03-WF-01 | Workflow và hậu kiểm | R04 đủ tên failure |
| PB03-WF-02 | Workflow và hậu kiểm | R05 đủ tên với cookie=false |
| PB03-WF-03 | Workflow và hậu kiểm | R05 đủ tên theo User-Agent |
| PB03-WF-04 | Workflow và hậu kiểm | R06 có event success |
| PB03-WF-09 | Workflow và hậu kiểm | Allowlist nguồn bảo trì |
| PB03-WF-10 | Workflow và hậu kiểm | Tập 5 tên failure có source.ip thiếu trong alert fixture |
| PB03-WF-12 | Workflow và hậu kiểm | Phát lại một alert sau khi đã deny |
| PB03-WF-13 | Workflow và hậu kiểm | Nginx responder QA timeout |
| PB03-WF-18 | Workflow và hậu kiểm | Thiếu log xác thực trong khi access log vẫn có |

## PB04

| Mã ca | Nhóm | Tình huống kiểm thử |
| --- | --- | --- |
| PB04-R07-D01 | Phát hiện | Replay URL log có nhãn dấu hiệu SQLi từ corpus |
| PB04-R07-D02 | Phát hiện | Replay URL log có nhãn dấu hiệu Path Traversal từ corpus |
| PB04-R07-D03 | Phát hiện | Replay biến thể biểu diễn SQLi đã được lưu có chữ ký thuộc rule |
| PB04-R07-D04 | Phát hiện | Replay biến thể biểu diễn Path Traversal đã được lưu có chữ ký thuộc rule |
| PB04-R07-D05 | Phát hiện | URL khớp có phản hồi 403, kiểm R07 ghi nhận dấu hiệu thử |
| PB04-R07-D06 | Phát hiện | Hai IP có mẫu khớp khác loại, đo từng alert R07 |
| PB04-R07-C01 | Đối chứng | URL tìm kiếm bình thường phản hồi 200 |
| PB04-R07-C02 | Đối chứng | Dấu hiệu chỉ ở trường referer, URL trung tính |
| PB04-R07-C03 | Đối chứng | Trường URL khớp nhưng dataset không phải nginx.access |
| PB04-R07-C04 | Đối chứng | Có HTTP 500 nhưng URL trung tính |
| PB04-R07-C05 | Đối chứng | Bản ghi khớp nằm trước lookback |
| PB04-R07-C06 | Đối chứng | Log lịch sử của đợt rà soát được duyệt trùng mẫu rule |
| PB04-R07-Q01 | Chất lượng dữ liệu | Bỏ url.original và giữ log thô |
| PB04-R07-Q02 | Chất lượng dữ liệu | Bỏ source.ip ở bản ghi khớp |
| PB04-R07-Q03 | Chất lượng dữ liệu | Bỏ event.dataset ở bản ghi khớp |
| PB04-R07-Q04 | Chất lượng dữ liệu | URL có giá trị ở trường khác sau chuẩn hóa |
| PB04-R07-Q05 | Chất lượng dữ liệu | Giả lập trường URL đã bị cắt trước khi vào rule |
| PB04-R07-Q06 | Chất lượng dữ liệu | Đo cùng một bản ghi qua R07 và R09 |
| PB04-R08-D01 | Phát hiện | Log Nginx có dấu hiệu ở bước đầu và 500 ở bước sau, cùng IP |
| PB04-R08-D02 | Phát hiện | Chuỗi đúng thứ tự có HTTP 200 xen giữa từ cùng IP |
| PB04-R08-D03 | Phát hiện | Hai bước có URL khác nhau nhưng cùng IP, ghi rõ khóa ghép thực tế |
| PB04-R08-D04 | Phát hiện | Bước 500 đến sau dấu hiệu 119 giây ở dữ liệu tổng hợp |
| PB04-R08-D05 | Phát hiện | Chuỗi đủ điều kiện xen một 500 cùng thời gian từ IP khác |
| PB04-R08-D06 | Phát hiện | Hai chuỗi đúng điều kiện ở hai IP, xác nhận ghép riêng |
| PB04-R08-C01 | Đối chứng | HTTP 500 đơn lẻ |
| PB04-R08-C02 | Đối chứng | Log dấu hiệu đơn lẻ |
| PB04-R08-C03 | Đối chứng | Hai bước đúng loại nhưng khác IP |
| PB04-R08-C04 | Đối chứng | HTTP 500 có timestamp trước log dấu hiệu |
| PB04-R08-C05 | Đối chứng | Bước 500 cách dấu hiệu 121 giây |
| PB04-R08-C06 | Đối chứng | Phiên rà soát hợp lệ và lỗi máy chủ khác nguyên nhân trùng IP và thời gian |
| PB04-R08-Q01 | Chất lượng dữ liệu | Bỏ url.original bước đầu |
| PB04-R08-Q02 | Chất lượng dữ liệu | Bỏ status_code bước sau |
| PB04-R08-Q03 | Chất lượng dữ liệu | Bỏ source.ip ở một bước |
| PB04-R08-Q04 | Chất lượng dữ liệu | Chuyển bước sau vào dataset không phải nginx.access |
| PB04-R08-Q05 | Chất lượng dữ liệu | Nạp bước 500 trước trong bulk, giữ timestamp theo thứ tự sự kiện |
| PB04-R08-Q06 | Chất lượng dữ liệu | Giữ một bản ghi duy nhất có cả dấu hiệu và HTTP 500 |
| PB04-R09-D01 | Phát hiện | Log khớp dấu hiệu, HTTP 200 và body đúng 1001 byte |
| PB04-R09-D02 | Phát hiện | Mẫu lịch sử khớp thứ hai, body 2048 byte |
| PB04-R09-D03 | Phát hiện | Bản ghi khớp có HTTP 200 và body 1500 byte xen đối chứng 404 cùng IP |
| PB04-R09-D04 | Phát hiện | Hai bản ghi hợp lệ từ hai nguồn, body khác nhau |
| PB04-R09-D05 | Phát hiện | Nhiều bản ghi của một nguồn, chỉ một bản ghi đủ đồng thời ba điều kiện |
| PB04-R09-D06 | Phát hiện | Bản ghi đủ điều kiện đứng gần cuối cửa sổ đánh giá |
| PB04-R09-C01 | Đối chứng | Body đúng 1000 byte khi URL khớp và HTTP 200 |
| PB04-R09-C02 | Đối chứng | Body 999 byte khi URL khớp và HTTP 200 |
| PB04-R09-C03 | Đối chứng | URL khớp và body lớn nhưng HTTP 403 |
| PB04-R09-C04 | Đối chứng | HTTP 200 và body lớn với URL trung tính |
| PB04-R09-C05 | Đối chứng | Dấu hiệu có ở URL nhưng log ở dataset khác nginx.access |
| PB04-R09-C06 | Đối chứng | Trang báo lỗi tùy biến trả HTTP 200 và body lớn trong đợt rà soát hợp lệ |
| PB04-R09-Q01 | Chất lượng dữ liệu | Bỏ http.response.body.bytes |
| PB04-R09-Q02 | Chất lượng dữ liệu | Bỏ status_code |
| PB04-R09-Q03 | Chất lượng dữ liệu | Bỏ url.original |
| PB04-R09-Q04 | Chất lượng dữ liệu | Bỏ source.ip |
| PB04-R09-Q05 | Chất lượng dữ liệu | Giá trị body_bytes ở raw khác giá trị đã chuẩn hóa |
| PB04-R09-Q06 | Chất lượng dữ liệu | Bản ghi 1001 byte đến muộn nhưng còn lookback |
| PB04-WF-01 | Workflow và hậu kiểm | Duyệt alert SQLi replay |
| PB04-WF-02 | Workflow và hậu kiểm | Duyệt alert Path Traversal replay |
| PB04-WF-03 | Workflow và hậu kiểm | Từ chối yêu cầu R07 |
| PB04-WF-04 | Workflow và hậu kiểm | Đợi hết hạn duyệt |
| PB04-WF-07 | Workflow và hậu kiểm | R08 có chuỗi HTTP 500 |
| PB04-WF-08 | Workflow và hậu kiểm | R09 có 200 và body đủ ngưỡng |
| PB04-WF-09 | Workflow và hậu kiểm | Alert R08 từ nguồn được bảo vệ |
| PB04-WF-13 | Workflow và hậu kiểm | Responder QA báo mục PRESENT nhưng rule WAN thử không hoạt động |
| PB04-WF-15 | Workflow và hậu kiểm | Mục lab hết TTL 7200 giây theo cấu hình hiện có |

## PB05

| Mã ca | Nhóm | Tình huống kiểm thử |
| --- | --- | --- |
| PB05-R16-D01 | Phát hiện | Tạo task vô hại trong thư mục thử có XML cấu hình |
| PB05-R16-D02 | Phát hiện | Task thử có tên lồng hai thư mục dưới cây lab |
| PB05-R16-D03 | Phát hiện | Task thử có khoảng trắng trong tên, xác nhận alert giữ đủ tên |
| PB05-R16-D04 | Phát hiện | Hai task khác tên cùng host và có hai event riêng |
| PB05-R16-D05 | Phát hiện | Cùng tên task trên hai host thử, xác minh host của từng alert |
| PB05-R16-D06 | Phát hiện | Task thử một lần với cấu hình XML khác nhưng vẫn có event 4698 đúng kênh |
| PB05-R16-C01 | Đối chứng | Event cập nhật task 4702 |
| PB05-R16-C02 | Đối chứng | Event xóa task 4699 |
| PB05-R16-C03 | Đối chứng | Event 4698 nằm ngoài Security |
| PB05-R16-C04 | Đối chứng | Event 4698 thuộc nhánh Microsoft bị lọc |
| PB05-R16-C05 | Đối chứng | Event 4698 có tên khớp mẫu ngoại lệ OneDrive Update |
| PB05-R16-C06 | Đối chứng | Task bảo trì vô hại ngoài tập ngoại lệ vẫn sinh cảnh báo |
| PB05-R16-Q01 | Chất lượng dữ liệu | Bỏ event.code |
| PB05-R16-Q02 | Chất lượng dữ liệu | Bỏ winlog.channel |
| PB05-R16-Q03 | Chất lượng dữ liệu | Bỏ TaskName |
| PB05-R16-Q04 | Chất lượng dữ liệu | Bỏ XML TaskContent |
| PB05-R16-Q05 | Chất lượng dữ liệu | Bỏ host.name và giữ TaskName |
| PB05-R16-Q06 | Chất lượng dữ liệu | Phát lại event có timestamp đến trễ |
| PB05-WF-01 | Workflow và hậu kiểm | Duyệt task vô hại đang Ready |
| PB05-WF-04 | Workflow và hậu kiểm | Từ chối task thử |
| PB05-WF-05 | Workflow và hậu kiểm | Yêu cầu hết hạn |
| PB05-WF-07 | Workflow và hậu kiểm | Event thiếu TaskName |
| PB05-WF-09 | Workflow và hậu kiểm | Task biến mất giữa lúc yêu cầu và duyệt |
| PB05-WF-10 | Workflow và hậu kiểm | Task đã Disabled trước lượt |
| PB05-WF-13 | Workflow và hậu kiểm | QA thất bại lúc xuất XML |
| PB05-WF-14 | Workflow và hậu kiểm | QA vô hiệu hóa báo thành công nhưng TaskState vẫn Ready |
| PB05-WF-17 | Workflow và hậu kiểm | Terminal ghi thiếu verified_at |

## PB06

| Mã ca | Nhóm | Tình huống kiểm thử |
| --- | --- | --- |
| PB06-R37-D01 | Phát hiện | Replay proctitle đã chuẩn hóa, mẫu nhóm thứ nhất từ corpus |
| PB06-R37-D02 | Phát hiện | Replay mẫu nhóm thứ hai từ corpus, cùng kiểu event |
| PB06-R37-D03 | Phát hiện | Một mẫu hợp lệ xen bản ghi SYSCALL cùng audit sequence |
| PB06-R37-D04 | Phát hiện | Hai host khác nhau mỗi host có một proctitle khớp |
| PB06-R37-D05 | Phát hiện | Một host có nhiều dòng audit, chỉ một proctitle đủ điều kiện |
| PB06-R37-D06 | Phát hiện | Replay bản ghi đủ điều kiện về gần cuối lookback |
| PB06-R37-C01 | Đối chứng | Proctitle của tác vụ shell bình thường |
| PB06-R37-C02 | Đối chứng | Dấu hiệu lịch sử chỉ có ở message, proctitle trung tính |
| PB06-R37-C03 | Đối chứng | Dữ liệu tương tự nhưng event.action là syscall |
| PB06-R37-C04 | Đối chứng | Mẫu tiến trình ngoài tập nhận diện |
| PB06-R37-C05 | Đối chứng | Bản ghi khớp nằm trước lookback |
| PB06-R37-C06 | Đối chứng | Tiện ích phục vụ lab được phép tạo log có chữ ký trùng |
| PB06-R37-Q01 | Chất lượng dữ liệu | Bỏ auditd.log.proctitle |
| PB06-R37-Q02 | Chất lượng dữ liệu | Bỏ host.name |
| PB06-R37-Q03 | Chất lượng dữ liệu | Bỏ event.action |
| PB06-R37-Q04 | Chất lượng dữ liệu | Giữ nội dung ở dạng raw chưa chuẩn hóa |
| PB06-R37-Q05 | Chất lượng dữ liệu | Tách bản ghi audit theo sequence rồi nhập không theo thứ tự |
| PB06-R37-Q06 | Chất lượng dữ liệu | Alert có proctitle hợp lệ nhưng dữ liệu đích bị ẩn trong fixture |
| PB06-WF-01 | Workflow và hậu kiểm | Replay R37 có đích thử nhận diện được |
| PB06-WF-02 | Workflow và hậu kiểm | Probe TCP nội bộ vô hại trước và sau block |
| PB06-WF-04 | Workflow và hậu kiểm | Một host có hai alert ở hai đích thử riêng |
| PB06-WF-07 | Workflow và hậu kiểm | Proctitle không đủ dữ liệu để suy ra đích |
| PB06-WF-09 | Workflow và hậu kiểm | Đích được thiết kế loại trừ hoặc thuộc tài sản được bảo vệ |
| PB06-WF-12 | Workflow và hậu kiểm | Alert lặp một đích đã chặn |
| PB06-WF-13 | Workflow và hậu kiểm | Responder QA lỗi thêm vào bảng |
| PB06-WF-14 | Workflow và hậu kiểm | Alias có IP nhưng probe vẫn đi qua |
| PB06-WF-16 | Workflow và hậu kiểm | Mục egress hết TTL theo bản cấu hình |

## PB07

| Mã ca | Nhóm | Tình huống kiểm thử |
| --- | --- | --- |
| PB07-R43-D01 | Phát hiện | Hai bản ghi mẫu SYSCALL đúng thứ tự trên cùng host |
| PB07-R43-D02 | Phát hiện | Đổi sang mẫu thuộc một họ tiến trình đóng gói khác trong tập rule |
| PB07-R43-D03 | Phát hiện | Đổi sang mẫu thuộc một họ tiến trình truyền khác trong tập rule |
| PB07-R43-D04 | Phát hiện | Chuỗi hợp lệ xen nhiều bản ghi kiểu EXECVE, kiểm SYSCALL mục tiêu |
| PB07-R43-D05 | Phát hiện | Chuỗi cùng host có hai mốc cách 9 phút 59 giây trong dữ liệu thử trên bản sao rule đo maxspan |
| PB07-R43-D06 | Phát hiện | Hai host có chuỗi riêng, kiểm alert tương ứng với từng host |
| PB07-R43-C01 | Đối chứng | Chỉ có bước đóng gói |
| PB07-R43-C02 | Đối chứng | Chỉ có bước truyền |
| PB07-R43-C03 | Đối chứng | Hai bước ở hai host khác nhau |
| PB07-R43-C04 | Đối chứng | Bước truyền có timestamp trước bước đóng gói |
| PB07-R43-C05 | Đối chứng | Hai bước cách 10 phút 1 giây trong dữ liệu thử trên bản sao rule đo maxspan |
| PB07-R43-C06 | Đối chứng | Backup và truyền file hợp lệ trên cùng host tạo chuỗi trùng |
| PB07-R43-Q01 | Chất lượng dữ liệu | Bỏ host.name ở một bước |
| PB07-R43-Q02 | Chất lượng dữ liệu | Bỏ process.name ở SYSCALL bước đầu |
| PB07-R43-Q03 | Chất lượng dữ liệu | Đưa process.name chỉ vào bản ghi EXECVE |
| PB07-R43-Q04 | Chất lượng dữ liệu | Bỏ event.action ở bước truyền |
| PB07-R43-Q05 | Chất lượng dữ liệu | Bước truyền ingest trễ nhưng timestamp nguồn vẫn trong maxspan và còn lookback |
| PB07-R43-Q06 | Chất lượng dữ liệu | Hai lượt gần nhau trên cùng host có các bước xen kẽ |
| PB07-R44-D01 | Phát hiện | Hai bản ghi mẫu 4104 đúng thứ tự trên cùng host |
| PB07-R44-D02 | Phát hiện | Mẫu thứ hai có họ sự kiện gửi khác trong tập lọc |
| PB07-R44-D03 | Phát hiện | Chuỗi đúng thứ tự xen log PowerShell trung tính |
| PB07-R44-D04 | Phát hiện | Tên tệp nén mẫu khác nhưng hai Script Block vẫn thỏa điều kiện |
| PB07-R44-D05 | Phát hiện | Hai mốc cách 9 phút 59 giây trên cùng host trong dữ liệu thử trên bản sao rule đo maxspan |
| PB07-R44-D06 | Phát hiện | Hai host có chuỗi hợp lệ riêng, kiểm alert từng host |
| PB07-R44-C01 | Đối chứng | Chỉ có Script Block nén |
| PB07-R44-C02 | Đối chứng | Chỉ có Script Block truyền |
| PB07-R44-C03 | Đối chứng | Hai bước ở hai host khác nhau |
| PB07-R44-C04 | Đối chứng | Bước gửi tới trước bước nén theo timestamp nguồn |
| PB07-R44-C05 | Đối chứng | Hai bước cách 10 phút 1 giây trong dữ liệu thử trên bản sao rule đo maxspan |
| PB07-R44-C06 | Đối chứng | Quy trình sao lưu hợp lệ tạo hai Script Block cùng mẫu |
| PB07-R44-Q01 | Chất lượng dữ liệu | Bỏ trường powershell.file.script_block_text ở bước nén |
| PB07-R44-Q02 | Chất lượng dữ liệu | Giữ Script Block chỉ ở trường winlog thô |
| PB07-R44-Q03 | Chất lượng dữ liệu | Bỏ host.name ở bước gửi |
| PB07-R44-Q04 | Chất lượng dữ liệu | Một bước có event.code khác 4104 |
| PB07-R44-Q05 | Chất lượng dữ liệu | Thay thứ tự ingest nhưng giữ timestamp nguồn hợp lệ |
| PB07-R44-Q06 | Chất lượng dữ liệu | Replay chuỗi có đường dẫn archive chưa được trích xuất |
| PB07-WF-01 | Workflow và hậu kiểm | Duyệt alert R43 |
| PB07-WF-02 | Workflow và hậu kiểm | Duyệt R43 khi fixture có cả metadata Windows không liên quan |
| PB07-WF-03 | Workflow và hậu kiểm | Từ chối R43 |
| PB07-WF-04 | Workflow và hậu kiểm | Đợi hết hạn duyệt R43 |
| PB07-WF-05 | Workflow và hậu kiểm | Duyệt khi file đã vắng nhưng vẫn có địa chỉ đích |
| PB07-WF-07 | Workflow và hậu kiểm | Duyệt alert R44 |
| PB07-WF-08 | Workflow và hậu kiểm | Duyệt R44 khi fixture có dấu hiệu Ubuntu xen kẽ |
| PB07-WF-09 | Workflow và hậu kiểm | Từ chối R44 |
| PB07-WF-12 | Workflow và hậu kiểm | Chỉ có log 4104 mà không trích được đích |
| PB07-WF-13 | Workflow và hậu kiểm | R43 QA cách ly đạt nhưng chặn egress lỗi |
| PB07-WF-14 | Workflow và hậu kiểm | R44 QA chặn egress đạt nhưng file vẫn còn |
| PB07-WF-17 | Workflow và hậu kiểm | Hoàn nguyên lượt đã cách ly và chặn |

## Ghi nhận kết quả

Mỗi lượt ghi mã ca, rule, thực thể, nguồn dữ liệu, ID cảnh báo và ID thực thi Shuffle nếu có. Với log phát lại, đo từ lúc ingest bản ghi đủ điều kiện. Với workflow, ghi nhánh xử lý và trạng thái quan sát được sau ứng phó. Khi tổng hợp theo playbook, ghi số lượt đã chạy và cỡ mẫu của từng chỉ số.
