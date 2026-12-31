# Trước và sau khi sửa hạ tầng

Dựng tự động từ `evidence/` lúc 07:21 24/12/2026 UTC. "Trước" là hệ thống tới 16:07 UTC ngày 23/12; số dòng log và số stream "trước" lấy từ 11:20–12:20 UTC ngày 22/12, lúc chỉ có lưu lượng hợp lệ. "Sau" là hệ thống từ 04:00 UTC ngày 24/12.

**Không bước nào phải quay lui.**

## 1. Từng lỗi

| # | Lỗi | Trước | Sau | Bằng chứng (`evidence/suahatang/`) |
|---|---|---|---|---|
| 1 | NetworkPolicy ở AWS không chặn được pod cùng namespace | 14/22 ô đúng chính sách | 22/22 ô đúng | `netpol-matrix-truoc.txt`, `netpol-matrix-sau-44c.txt` |
| 2 | OpenStack mở cho cả dải pod | Mọi pod vào được Postgres, OPA, crapi-identity | Pod lạ bị chặn cả 4/4 lần thử | `os-pod-la-sau-45.txt` |
| 2b | Đường vòng qua NodePort vào Postgres | Lọt 12/12 đường | Lọt 0/12 đường | `nodeport-probe-truoc.txt`, `nodeport-probe-sau.txt` |
| 3 | BFF từ chối thay cho PDP | OPA không ghi lần từ chối nào của D3, D4, D6 | PDP từ chối, đủ decision log: D3 200/200, D4 200/200, D6 200/200. `decided_by`: {"pdp": 200} (D3) | `test46.json`, `decision-log-tu-choi.jsonl`, `../G1-sau/` |
| 4 | Decision log chứa nguyên token và cookie phiên | Trong 60 phút: 4.152 dòng có chữ ký token, 11.799 dòng có cookie còn chữ ký | 0 và 0 dòng. **Nhật ký WAF thì chưa che**, xem mục 5 | `check-log-compat-T2-T3.txt`, `cookie-trong-log.txt` |
| 5 | Nhãn `opa_result` lấy cả object | Luật Access Denied và Lateral Movement không kích hoạt | Lateral kích hoạt: D5a 20/20, D5b 20/20 đợt | `../G1-sau/rounds.csv` |
| 6 | Quá nhiều nhãn Loki | 5054 stream `opa-decisions` (đếm qua API series, cùng 60 phút dùng để so log) | 35 stream trong 60 phút | `so-stream.json` |
| 7 | Bắt tay TLS hỏng không có log | 0 dòng log cho 400 lần thử | 402 dòng log cho 400 lần thử | `edge-connection-mau.jsonl` |
| 8 | Khoá Device CA nằm trên đĩa | Chỉ có bản trên đĩa | **Vault đã ký, bản trên đĩa chờ xóa** (người dùng tự cất và xóa) | `../M3/device-ca-sau.txt` |

## 2. Cảnh báo đúng chủ thể, trên 20 đợt mỗi mã

"Luật có sẵn" là luật của kho mã. "Luật tạm" là 4 luật `eval-*` do đợt đánh giá thêm, đã gỡ lúc 04:02 UTC ngày 24/12.

| Mã | Tình huống | Trước, luật có sẵn | Trước, luật tạm | Sau, luật chính thức | Tên luật chính thức |
|---|---|---|---|---|---|
| D1 | không có chứng chỉ | 0/20, không có luật | – | **20/20** (83,2–100,0%) | crAPI — Thiết bị không có chứng chỉ hợp lệ bị từ chối ở biên |
| D2 | chứng chỉ hết hạn | 0/20, không có luật | – | **20/20** (83,2–100,0%) | crAPI — Thiết bị không có chứng chỉ hợp lệ bị từ chối ở biên |
| D3 | thiết bị không đạt posture | 0/20, không kích hoạt | 20/20 | **20/20** (83,2–100,0%) | crAPI — Thiết bị không đạt trạng thái an toàn, bị từ chối nhiều lần |
| D4 | chưa OTP | 0/20, không kích hoạt | 20/20 | **20/20** (83,2–100,0%) | crAPI — Gọi thẳng thao tác nhạy cảm khi chưa xác thực tăng cường |
| D5a | gọi ngoài đồ thị, chặn ở L4 | 0/20, không kích hoạt | 20/20 | **20/20** (83,2–100,0%) | crAPI — Lateral Movement (service→service ngoài service_acl) |
| D5b | gọi ngoài đồ thị, đã mở L4 | 0/20, không kích hoạt | 16/20 | **20/20** (83,2–100,0%) | crAPI — Lateral Movement (service→service ngoài service_acl) |
| D5c | đúng dịch vụ, sai đường dẫn | không đo (ca mới) | – | **6/6** (54,1–100,0%) | crAPI — Lateral Movement (service→service ngoài service_acl) |
| D6 | BFLA | không phân biệt được (*) | 20/20 | **20/20** (83,2–100,0%) | crAPI — BFLA: user thường gọi endpoint admin/management |

(*) Luật BFLA cũ đã bật sẵn từ 06:00:30 tới 06:50:30 UTC ngày 23/12 do nhiễu nền, là một cảnh báo chung không ghi người dùng, nên không tính là phát hiện D6.

## 3. Chặn và thời gian báo sau khi sửa

"Bị chặn" chỉ tính khi phía gọi và nhật ký cùng ghi nhận.

| Mã | Bị chặn | Khoảng tin cậy 95% | Thư gói bằng chứng: trung vị / p95 / lớn nhất (giây) | Trước khi sửa: trung vị |
|---|---|---|---|---|
| D1 | 200/200 | 98,2–100,0% | 49,9 / 74,0 / 81,2 (n=20) | không có thư |
| D2 | 200/200 | 98,2–100,0% | 51,3 / 77,9 / 78,7 (n=20) | không có thư |
| D3 | 200/200 | 98,2–100,0% | 76,8 / 82,7 / 83,8 (n=20) | 42,2 |
| D4 | 200/200 | 98,2–100,0% | 75,0 / 80,9 / 83,9 (n=20) | 40,5 |
| D6 | 200/200 | 98,2–100,0% | 53,5 / 60,2 / 62,5 (n=20) | 39,1 |
| D5a | 200/200 | 98,2–100,0% | 36,1 / 64,2 / 64,3 (n=20) | 36,3 |
| D5b | 200/200 | 98,2–100,0% | 35,6 / 65,2 / 65,6 (n=20) | 36,2 |
| D5c | 60/60 | 94,0–100,0% | 45,1 / 62,2 / 62,2 (n=6) | không đo (ca mới) |

Đợt mà số phía gọi và số dòng log khác nhau (đợt, phía gọi, log): D1: [[4, 10, 11], [5, 10, 11]]. Dòng dư ở D1 là phép dò đường hầm của chính đợt đánh giá (xem `THAYDOI.md` mục G).

Thời gian trung vị "trước" đo bằng luật tạm (cửa sổ và ngưỡng khác luật chính thức), nên không dùng hai cột này để kết luận hệ thống nhanh hơn hay chậm hơn.

## 4. Ca thêm

- **D5c, đúng dịch vụ nhưng sai đường dẫn:** 60/60 bị OPA từ chối, lý do `service_acl` 60. NetworkPolicy cho qua vì cặp dịch vụ này được phép.
- **Gọi từ uid 1337 (bỏ qua sidecar):** phía gọi {'000': 10}, số dòng log nhắc tới yêu cầu: 0. Bị chặn ở L4 nhưng không để lại dấu vết. Đây là hạn chế.

| D8, 50 yêu cầu mỗi loại | OWASP CRS khớp | PDP từ chối (decision log) | Trước khi sửa, PDP từ chối |
|---|---|---|---|
| chưa OTP | 0/50 | 50/50 | 0/50 (BFF chặn 50/50) |
| BFLA | 26/50 | 50/50 | 0/50 (BFF chặn 50/50) |
| di chuyển ngang, giữ nguyên hệ thống (5 đợt đầu của D5a) | không đi qua WAF | 0/50, bị chặn trước ở L4 | 50/50 |
| di chuyển ngang, đã mở L4 (5 đợt đầu của D5b) | không đi qua WAF | 50/50 | 50/50 |

## 5. Hạn chế còn lại

- Thư gói bằng chứng của incident-analyzer không ghi chủ thể. Thư của Grafana thì có.
- Mọi pod trong `crapi` ở AWS vẫn mở được kết nối tới NodePort 30432 của Postgres (`postgres-ket-noi-moi-sau-45.txt`).
- Nhật ký WAF (`waf-audit`) vẫn ghi **cookie phiên còn nguyên chữ ký** cho các yêu cầu bị từ chối hoặc lỗi, ví dụ 59 dòng trong 10 phút 06:40–06:50 UTC ngày 24/12. Bản vá 0003 chỉ che nhật ký của OPA. Ai đọc được Loki vẫn có thể dùng lại các phiên đó tới khi hết hạn 6 giờ (`cookie-trong-log.txt`).
- `source_ip` luôn là 127.0.0.1 vì mọi lưu lượng vào qua port-forward.
- Khoá ký JWT nội bộ của crAPI là khoá đi kèm mã nguồn crAPI và nằm trong kho mã (`../M3/phan-loai-24-12.md`).
- Mất 30 trong 14.072 dòng quyết định, đều từ 16:12 tới 16:36 UTC ngày 23/12, khi Loki khởi động lại ở bước 4.1. Không dùng khoảng này cho số đo nào.
