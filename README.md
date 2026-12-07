# ELK × Shuffle SIEM–SOAR Lab

> Danh mục vận hành dùng mã PB01–PB07 theo thứ tự kịch bản. Xem [ánh xạ rule và ATT&CK](docs/mitre-attack-coverage.md) để đối chiếu các mã hiện tại với minh chứng.

![Ảnh bìa ELK × Shuffle SIEM / SOAR Lab](screenshots/architecture/cover.png)

Đồ án xây dựng và đánh giá hệ thống giám sát an ninh trên VMware và AWS EC2. ELK thu thập log Windows, Linux, web và pfSense, phát hiện hành vi theo MITRE ATT&CK rồi chuyển cảnh báo sang Shuffle. Playbook có thể gửi thông báo, thực hiện ứng phó hoặc chờ analyst phê duyệt. OPS3 tổng hợp kết quả theo từng đợt kiểm thử.

## Kết quả

| Phần | Trạng thái ghi nhận |
| --- | --- |
| Kiểm thử 06–07/12/2026 | [31 ca kiểm thử PB01–PB07](docs/evidence/31-ca-kiem-thu.md). Phát hiện đúng 28/28 ca đơn lẻ và 11/11 chặng trong 3 ca chuỗi. |
| Thu thập log | Tài liệu hạ tầng ghi nhận dữ liệu Windows, Ubuntu, Nginx và pfSense trong Elasticsearch. |
| PB01 | Có biên bản đầu cuối cho một ca đối chứng bằng lưu lượng thật và một ca dương tính bằng log giả lập. |
| Đợt triển khai 24–25/11/2026 | Biên bản ghi nhận 8 workflow và 16 rule trong đợt này, ngoài luồng PB01 đã có từ trước. |
| Kiểm thử ứng phó | [Biên bản hậu kiểm theo playbook và rule](docs/evidence/playbook-deployment-results.md) |

Xem [kết quả và cách đo](docs/results.md) và [các mục còn trống](docs/pending.md).

## Kiến trúc hệ thống

![Sơ đồ VMware Lab kết nối AWS EC2 qua WireGuard](screenshots/architecture/network-topology.svg)

| Lớp | Thành phần | Nhiệm vụ |
| --- | --- | --- |
| Mạng lab | VMware, pfSense, WireGuard | Kết nối máy lab với EC2 và chuyển log firewall, DNS |
| Thu thập | Sysmon, Winlogbeat, Filebeat, auditd, Nginx | Ghi và chuyển log nguồn |
| SIEM | Logstash, Elasticsearch, Kibana | Chuẩn hóa, lưu trữ và phát hiện |
| SOAR | Alert Forwarder, Shuffle, OpenSearch | Chuyển cảnh báo, điều phối workflow và lưu trạng thái Shuffle |
| Vận hành | Telegram, OPS3 | Thông báo, ghi hậu kiểm và tổng hợp chỉ số |

Chi tiết ở [kiến trúc](docs/architecture.md) và [luồng ứng phó](configs/shuffle/workflow.md).

## Kịch bản giám sát

Các trường hợp đã mô tả gồm quét cổng chu vi, hoạt động web bất thường, xác thực bất thường, tải file đáng nghi, tác vụ định kỳ và thay đổi nhật ký Windows. Bảng [kịch bản giám sát](docs/scenarios.md) gắn từng playbook với nguồn log và chế độ ứng phó. Bảng [MITRE ATT&CK](docs/mitre-attack-coverage.md) đối chiếu kỹ thuật và rule.

## Bắt đầu

Để kiểm tra phần tổng hợp OPS3 với dữ liệu mẫu có sẵn, chạy từ thư mục gốc của repo bằng Python 3.

```bash
python -B scripts/metrics/test_ops3_metrics.py
```

Xem [hướng dẫn cấu hình](docs/setup.md) để kiểm tra đường thu log, cấu hình forwarder và chuẩn bị Shuffle. Các mẫu cấu hình dùng hai mạng Docker `elk` và `shuffle`. Kibana và giao diện Shuffle mặc định chỉ bind vào loopback.

## Cấu trúc repo

```text
docs/           Kiến trúc, cấu hình, kịch bản, kết quả và nguồn Mermaid
configs/        ELK, rule Elastic, Beats và Shuffle
scripts/        Forwarder, rule generator, OPS3 và trình xử lý phòng thủ
screenshots/    Ảnh bìa, sơ đồ và thư mục dành cho ảnh nghiệm thu
```
