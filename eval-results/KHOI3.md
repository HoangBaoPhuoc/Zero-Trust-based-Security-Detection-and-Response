# Khối 3: độ trễ và chịu tải

Đo từ 07:25 tới 12:07 UTC ngày 24/12/2026, sau khi đã sửa hạ tầng, không có lưu lượng nền. Mọi số lấy từ `evidence/`, tạo bằng `scripts/report_khoi3.py`.

## Các ý chính

1. **Chi phí của Zero Trust trên một chặng gọi:** mTLS thêm 1,48 ms, OPA thêm 2,65 ms (p50). Ở p99 là 2,17 ms và 4,67 ms.
2. **Sức chịu tải:** cả 3 lần đều giữ được 60 yêu cầu/giây. Từ 90 yêu cầu/giây thì p99 vượt 5 giây. Chỗ nghẽn là BFF: chỉ có 1 bản sao và bị giới hạn 0,3 nhân CPU. Gateway và OPA còn dư.
3. **Sang cloud khác** thêm khoảng 189 ms mỗi lời gọi, lớn hơn nhiều so với chi phí của mTLS và OPA. RTT của đường WireGuard là khoảng 188 ms.
4. **YC9 (lớp phát hiện không ảnh hưởng người dùng) không đạt hoàn toàn:** bật lớp phát hiện làm p50 tăng 0,8–1,1 ms và p95 tăng 38–376 ms, ở cả 3 cặp đo.
5. **Mất nhật ký khi Promtail ngừng lúc tải cao:** xem mục K1.
6. **incident-analyzer** xử lý đủ 500/500 cảnh báo, không mất cảnh báo nào.

## E1. Chi phí của mTLS và OPA (`kb2-dotre`)

17 yêu cầu/giây, 5 lần mỗi cấu hình, thứ tự xáo trộn, không rơi yêu cầu nào. Giá trị là trung vị của 5 lần.

| Cấu hình | n | p50 (ms) | p95 (ms) | p99 (ms) |
|---|---|---|---|---|
| Không sidecar | 51.005 | 0,70 | 1,01 | 1,26 |
| Sidecar + mTLS STRICT | 51.005 | 2,18 | 2,65 | 3,43 |
| Sidecar + mTLS + OPA | 51.002 | 4,83 | 6,31 | 8,10 |

## E2. Chịu tải (`kb2-chiutai`)

| Yêu cầu/giây | Số lần đo đủ | p50 (ms) | p95 (ms) | p99 (ms) | Hoàn thành/giây | CPU cao nhất của BFF |
|---|---|---|---|---|---|---|
| 10 | 3/3 | 21,2 | 28,8 | 73,7 | 10,0 | 0,046 |
| 25 | 3/3 | 20,1 | 31,3 | 91,0 | 24,9 | 0,100 |
| 50 | 3/3 | 18,7 | 191,1 | 381,9 | 49,8 | 0,170 |
| 60 | 3/3 | 19,1 | 380,4 | 607,1 | 59,7 | 0,198 |
| 75 | 2/3 | 563,1 | 2.282,6 | 3.588,2 | 72,5 | 0,300 |
| 90 | 0/3 | – | – | – | 55,0 | 0,300 |
| 100 | 0/3 | – | – | – | 53,7 | 0,295 |
| 200 | 0/3 | – | – | – | 33,1 | 0,299 |
| 400 | 0/3 | – | – | – | 47,6 | 0,299 |

Từ 90 trở lên, mỗi lần đo tự dừng sau khoảng 37 giây vì chạm điều kiện dừng, nên không có p50, p95, p99. Số hoàn thành mỗi giây lấy từ nhật ký của WAF. Ba mức 60, 75, 90 là đo thêm để tìm điểm gãy.

Khi quá tải, bước kiểm tra quyền không trả lời kịp thì yêu cầu bị từ chối (403), không được cho qua (`evidence/E2/qua-tai-403.txt`).

## E3. OPA (`kb2-opa`)

| Yêu cầu/giây | Quyết định/giây | p50 (ms) | p95 (ms) | p99 (ms) | CPU (nhân) | n |
|---|---|---|---|---|---|---|
| 10 | 30,0 | 0,58 | 0,84 | 2,08 | 0,047 | 1.079 |
| 25 | 75,2 | 0,57 | 0,86 | 1,71 | 0,113 | 2.706 |
| 50 | 150,6 | 0,52 | 0,84 | 1,72 | 0,241 | 5.422 |
| 60 | 180,0 | 0,52 | 1,23 | 5,80 | 0,255 | 6.481 |
| 75 | 216,0 | 0,50 | 1,53 | 4,09 | 0,323 | 5.183 |

Chỉ có cụm AWS, vì đường được thử không gọi sang OpenStack. Mỗi yêu cầu của người dùng sinh khoảng 3 quyết định.

## E4. Gọi giữa hai cloud (`kb2-dotre-liencloud`)

| Loại | n | Phần đi đường p50 (ms) | p95 (ms) | p99 (ms) |
|---|---|---|---|---|
| Cùng cụm, tới crapi-web | 1.701 | 1 | 2 | 2 |
| Cùng cụm, tới crapi-community | 1.698 | 1 | 2 | 2 |
| AWS sang OpenStack, tới crapi-identity | 1.702 | 190 | 192 | 203 |

Nhật ký Envoy ghi thời gian theo mili giây nguyên, nên số cùng cụm chỉ chính xác tới 1 ms.

## K1. Thu thập nhật ký và YC9 (`kb4-chiutai-nhatky`)

| Yêu cầu/giây | Dòng/giây | MB/giây | CPU Loki | CPU Promtail (AWS) |
|---|---|---|---|---|
| 10 | 282 | 0,23 | 0,019 | 0,051 |
| 25 | 644 | 0,54 | 0,027 | 0,080 |
| 50 | 1.326 | 1,14 | 0,038 | 0,129 |
| 60 | 1.561 | 1,34 | 0,047 | 0,141 |
| 75 | 1.874 | 1,61 | 0,061 | 0,167 |

Loki không loại dòng nào.

**YC9**, 50 yêu cầu/giây, 120 giây mỗi lần:

| Cặp | p50 bật / tắt | p95 bật / tắt | p99 bật / tắt |
|---|---|---|---|
| 1 | 18,6 / 17,6 | 468,2 / 92,7 | 1.164,2 / 253,8 |
| 2 | 18,3 / 17,5 | 218,6 / 131,1 | 991,2 / 332,4 |
| 3 | 18,9 / 18,0 | 162,0 / 124,4 | 318,2 / 272,3 |

**Mất nhật ký khi tắt Promtail.** Bật lại xong, nhật ký chạy bình thường: cửa sổ bật cuối cùng có đủ 7.502 dòng WAF. Nhưng nhật ký sinh ra trong lúc tắt Promtail không được gửi bù đủ. Số dòng WAF trong ba cửa sổ tắt là 6.287, 1.209, 7.501, còn khi bật là 7.489, 7.488, 7.502. Số quyết định OPA khi tắt là 8.319, 7.833, 4.626, còn khi bật là 22.751, 22.784, 22.811.

Nguyên nhân: kubelet xoay file nhật ký container khi đạt 10 MiB; ở 50 yêu cầu/giây file của sidecar WAF đầy sau khoảng 6 phút, của OPA sau khoảng 3 phút. Promtail chỉ đọc *.log, nên phần đã bị xoay trong lúc Promtail ngừng thì không bao giờ được đọc. Bằng chứng: tên file 0.log.20261224-084737, -085418 (WAF), -085526, -085728 (OPA) trên hai worker.

Không ảnh hưởng số đo YC9, vì độ trễ lấy từ bộ sinh tải. Đây là hạn chế của hệ thống: Promtail ngừng vài phút lúc tải cao thì mất nhật ký của khoảng đó. Trường hợp chỉ đứt đường tới Loki mà Promtail vẫn chạy thì chưa đo ở mức tải này.

Cách sửa: Tăng container-log-max-size của kubelet trên các node. Chưa làm, vì từ khối 3 tới hết khối 4 không đổi cấu hình.

## K3. incident-analyzer (`kb4-chiutai-canhbao`)

| Đồng thời | Gói bằng chứng | Thư | Mất | Trung vị (giây) | p95 (giây) | Cảnh báo/giây | CPU cao nhất | Bộ nhớ (MiB) |
|---|---|---|---|---|---|---|---|---|
| 1 | 100 | 100 | 0 | 1,13 | 1,15 | 0,91 | 0,058 | 92 |
| 5 | 100 | 100 | 0 | 2,27 | 5,50 | 1,82 | 0,115 | 102 |
| 10 | 100 | 100 | 0 | 1,96 | 6,05 | 3,19 | 0,138 | 111 |
| 20 | 100 | 100 | 0 | 4,48 | 7,33 | 4,12 | 0,207 | 141 |
| 50 | 100 | 100 | 0 | 7,20 | 7,27 | 6,85 | 0,304 | 220 |

## F4. Đối chiếu trạng thái hai cụm (`kb4-k8s-doichieu`)

So với ảnh chụp ban đầu (2026-12-23T05:54:00Z): 96 thay đổi tự nhiên của Kubernetes, 27 đối tượng do các bước sửa hệ thống, 0 chưa rõ nguyên nhân, 0 do incident-analyzer.

## Đã dọn

Namespace `eval-bench` trên hai cụm, NodePort `eval-edge`, bản ghi SPIRE tạm và thư mục `~/eval-gen` trên aws_security đều đã xóa.

## Chưa có trong gói này

K2 (tốc độ chấm điểm), L3 (tài nguyên trong 24 giờ) và G3 (cảnh báo giả trong 24 giờ) thuộc khối 4, đang chạy.
