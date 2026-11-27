# Campaign v7 (trên v6 PDP) — kế hoạch nháp 18/11

Mục tiêu: dữ liệu để so Rule ngưỡng vs Model A (HTTP) vs Model B (HTTP + ZT), có cả tình huống bằng chứng đầy đủ và thiếu.
Không sửa file v5 đã freeze; v7 là module mới (`tests/campaign_*_v7.py`) sao chép từ v5 rồi mở rộng.

## 1. Cái v5 đã có và dùng lại
- 12 actor `victim01..12`, mỗi người một xe, 132 cặp (attacker, victim) có thứ tự, mỗi cặp đúng một unit, không lặp.
- Mỗi unit: 3 lần đọc object của nạn nhân; `burst` cách 2 s, `slow` cách 60 s. Workflow: `vehicle_location` và `mechanic_report`.
- Chia theo thời gian: round 0-3 fit, 4 calibration, 5 test_seen, 6-10 test_unseen. Buffer 7500 s giữa các khối.
- Lưu lượng nền: `load`, `n1_hard_benign`, `n2_noise`, chạy liên tục, tối thiểu 150 giờ.

## 2. Cái thiếu so với đề xuất (Bước 4) và cách thêm
| Kịch bản | v5 | v7 |
|---|---|---|
| BOLA 200/ALLOW burst | có | giữ (round 0-5) |
| BOLA tốc độ thấp | có | giữ (round 6-8, holdout) |
| **BOLA xen kẽ hành vi hợp lệ** | không | **mới**: round 9-10; giữa các lần đọc xe nạn nhân, attacker đọc xe của chính mình. Cần biến thể `interleave` trong adapter v7 |
| **Hợp lệ nhưng bất thường (đo FP)** | một phần | **mới** `n3_benign_anomaly`: chủ xe đọc xe của chính mình theo nhịp y hệt tấn công (3 lần cách 2 s, và 3 lần cách 60 s) + đọc lại liên tục. Đây là chỗ luật ngưỡng báo nhầm |
| Thiếu bằng chứng (`unknown`) | chỉ ngẫu nhiên | **mới**: một nhóm unit chạy khi grant của nạn nhân chưa đồng bộ (trì hoãn đồng bộ có kiểm soát), nhãn `evidence=thin` |
| Xuyên microservice | 2 workflow | giữ 2 workflow (identity, workshop). Mở rộng nếu còn thời gian, không bắt buộc |

## 3. Nhãn và chia tập
- Nhãn theo quyền object thật (chủ xe lấy từ fixture, không từ verdict) và theo từng unit. Verdict của PDP không bao giờ được dùng làm nhãn.
- Chia theo thời gian và lần chạy độc lập như v5: fit / calibration / test_seen / test_unseen (slow + interleave + thin-evidence).
- Mỗi tập test phải đủ cửa sổ âm để đo Recall tại FPR 1% (kiểm tra số cửa sổ âm trước khi cam kết con số).

## 4. Đánh giá (đóng băng trước khi xem test)
- Rule ngưỡng: deny count, request rate, object count (đúng đề xuất).
- Rule mạnh `oa_foreign` (báo cáo riêng, không giấu).
- Model A (HTTP), Model A_strong (HTTP + lịch sử object), Model B (HTTP + ZT), XGBoost, cửa sổ 5 phút trượt 1 phút.
- Chỉ số: Recall@FPR1%, PR-AUC, precision, FP, thời gian phát hiện, khoảng tin cậy; ablation theo nhóm ZT; tách kết quả bằng chứng đầy đủ / thiếu.

## 5. Lịch
| Mốc | Việc |
|---|---|
| 19-21/11 | Viết adapter + background v7, test, rehearsal ngắn |
| 22-23/11 | Freeze v7, khởi động (cửa sổ 172 h) |
| ~30/11 | Thu xong |
| 30/11-7/12 | Build feature, train A/B, so sánh, ablation (chạy một lần) |
| 7-13/12 | Báo cáo; nộp 15/12 |

Ngân sách thời gian: 132 unit × 3900 s ≈ 143 h < cửa sổ 172 h.

## 6. Rủi ro đã biết
- Trước khi khởi động phải xác nhận không có deploy nào khác chạm cụm trong lúc thu (v5 đã bị gián đoạn lúc deploy v6).
- Đồng bộ grant (20 s + lan truyền ConfigMap) làm vài request đầu là `unknown`: đây là hành vi thật, phải ghi vào báo cáo.
- Nguồn sở hữu vẫn là grant BFF học được, chưa phải nguồn sự thật độc lập.
- Kết quả có thể không đạt mục tiêu định lượng; báo cáo theo số đo thật.
