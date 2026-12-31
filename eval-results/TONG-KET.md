# Tổng kết đánh giá ZTLab

Viết ngày 26/12/2026, cập nhật B2 ngày 28/12/2026. Số liệu lấy từ `eval-results/BAOCAO-DANHGIA.md`, `eval-results/evidence/B1-KHONG-RO-CHU/KET-QUA-B1.md` và `eval-results/evidence/B2-DA-DANG/KET-QUA-B2.md`. Giờ ghi theo giờ Việt Nam.

## 1. Tình trạng

| Phần | Tình trạng |
|---|---|
| Báo cáo đánh giá, 60 mục | 53 đã đo, 6 đo một phần (A5, B5, D8, L4, M3, N6), 1 chờ bạn quyết định (F0) |
| Sửa hạ tầng Zero Trust rồi đo lại | Xong, chỉ commit cục bộ, chưa push |
| 24 giờ đo báo nhầm (khối 4, mục G3) | Xong 25/12 |
| Đợt bổ sung B1 (báo cáo không rõ chủ) | Xong 26/12, đạt tiêu chí |
| Đợt bổ sung B2 (6 kiểu, 72 lượt, dữ liệu mới) | Xong 28/12, đạt tiêu chí |

## 2. Kết quả chính

### Chặn và cảnh báo (D1–D6)
| | Trước khi sửa | Sau khi sửa |
|---|---|---|
| Yêu cầu trái phép bị chặn, mỗi ca | 200/200 | 200/200 (ca mới D5c: 60/60) |
| Luật có sẵn hoặc luật chính thức báo được | 0/20 đợt ở D1–D5b; D6 không tính được vì luật đã kêu sẵn do nhiễu | 20/20 đợt ở cả bảy ca (D5c: 6/6) |
| NetworkPolicy đúng thiết kế | 14/22 ô | 22/22 ô |

Các số 20/20 và 16/20 "trước khi sửa" trong báo cáo đo bằng luật tạm, không phải khả năng có sẵn của hệ thống.

### BOLA và học máy
| Phép đo | Kết quả |
|---|---|
| Chỉ dùng Zero Trust | Không báo đợt nào: H6 0/86, H7 0/36 |
| D7, mô hình chính và H7 | Mỗi mô hình 20/20 đợt |
| Kiểm định chéo theo khối của mô hình chính (kết quả chính) | 365/384 đợt, 2,08 báo nhầm/ngày |
| B1, báo cáo không rõ chủ: chỉ kiểm tra quyền | 0/40 |
| B1: kiểm tra quyền, không rõ chủ thì dùng học máy | 40/40 (KTC 95% 91,2–100%), 0 báo nhầm trong 16,7 giờ |
| B2, chỉ XGBoost (phép đo chính) | 61/72 (KTC 95% 74,7–91,2%), 5 báo nhầm trong 30,2 giờ (3,98/ngày) |
| B2, chỉ kiểm tra quyền | 48/72, 0 báo nhầm |
| B2, kiểm tra quyền, không rõ chủ thì dùng XGBoost | 69/72 (KTC 95% 88,5–98,6%), 4 báo nhầm (3,18/ngày) |
| B2, kiểm tra quyền, không rõ chủ thì dùng luật lịch sử | 58/72 (KTC 95% 70,0–88,0%), 0 báo nhầm |

### Báo nhầm trong 24 giờ không có tấn công (130.400 yêu cầu)
| Cách phát hiện | Báo nhầm | KTC 95% |
|---|---|---|
| Luật chính thức | 392 | 354–433 |
| Mô hình chính `final-xgb-20261223` | 3 | 0,6–8,8 |
| Mô hình đối chiếu H7 | 4 | 1,1–10,2 |

Cả 392 cảnh báo của luật rơi vào 4 tài khoản tạo nhiễu (301) và BFF (91), không có cái nào ở 12 người dùng thường.

### Độ trễ và sức chịu tải
| Phép đo | Kết quả |
|---|---|
| mTLS thêm (p50) | 1,48 ms |
| OPA thêm (p50) | 2,65 ms |
| Gọi sang cloud khác thêm (p50) | khoảng 189 ms |
| Mức tải giữ được | 60 yêu cầu/giây, nghẽn ở BFF |
| Bật lớp phát hiện (YC9) | p50 tăng 0,8–1,1 ms, p95 tăng 38–376 ms |

## 3. Lưu ý khi viết khóa luận

1. **Không viết "học máy tốt hơn luật" dựa vào B1.** Kiểm tra quyền cộng một luật đơn giản cũng được 40/40, 0 báo nhầm. Phép so này làm sau khi đã xem điểm.
2. **B1 chỉ đo trường hợp dễ:** cả 40 báo cáo đều đã được chủ mở trước đó. Báo cáo chưa ai mở được đo ở B2: XGBoost 9/12, luật lịch sử 0/12. Chỉ có 12 lượt, và phép so với luật là phân tích thêm sau khi xem điểm.
3. **Không coi 392 là số báo nhầm của người dùng thật,** vì mức nhiễu do đợt đánh giá đặt ra.
4. **Không so mô hình chính với H7 bằng số 3 và 4,** hai số này quá ít.
5. **Không chấm mô hình chính trên H7,** vì toàn bộ H7 nằm trong tập huấn luyện của nó.
6. **YC9 không đạt hoàn toàn,** không viết "không ảnh hưởng".
7. **Cổng vào là Istio ingressgateway,** không phải Traefik. Các chỗ khác với bản mô tả nằm ở mục 3 của báo cáo.
8. **Trang web crAPI vẫn hiện ô đăng nhập riêng** sau khi đăng nhập Keycloak, dù các API đã dùng được (A5).

## 4. Việc cần bạn quyết định hoặc tự làm

1. **Bảy máy AWS:** giữ hay hủy. Không còn phép đo nào cần chúng (B2 đã chấm xong). Chi phí đo được khoảng 11,48 USD một ngày. (Dòng "B1 còn cần" ở mục 7 của báo cáo đã cũ.)
2. **`device-ca.key`:** cất một bản ngoại tuyến rồi tự xóa bản trên đĩa. Tới lúc đó YC11 mới đạt.
3. **Token GitHub** trong `~/.gh-cred-tmp`: thu hồi.
4. **F0:** chấp nhận ngưỡng 5 lần trong 5 phút là giả định, hay chọn lại cho lần sau.
5. **YC7 và YC9:** viết lại theo số đo.
6. **Khóa ký JWT của crAPI:** đổi khóa hay ghi là hạn chế.
7. **Tên các đợt thu 1–5:** đối chiếu với cách đánh số trong khóa luận.

## 5. Trong gói này có gì

| Đường dẫn | Nội dung |
|---|---|
| `TONG-KET.md` | File này |
| `eval-results/BAOCAO-DANHGIA.md` | **Báo cáo đánh giá đầy đủ, đọc trước** |
| `eval-results/evidence/B1-KHONG-RO-CHU/KET-QUA-B1.md` | Kết quả B1 |
| `eval-results/evidence/B2-DA-DANG/KET-QUA-B2.md` | Kết quả B2 |
| `eval-results/figures/` | Hình để chèn vào khóa luận (PNG, một số có thêm PDF) |
| `eval-results/results.json`, `runs.jsonl` | Số liệu của 60 mục và từng lượt đo |
| `eval-results/evidence/` | Minh chứng theo mã mục |
| `eval-results/TRUOC-SAU.md`, `KHOI3.md`, `BAOCAO-PHAN1.md` | Báo cáo từng chặng; khi khác nhau thì theo `BAOCAO-DANHGIA.md` |
| `eval-results/THAYDOI.md` | Nhật ký mọi thay đổi trên hệ thống |
| `eval-results/patches-cuoi/` | Các bản vá Zero Trust đã áp |
| `eval-results/scripts/` | Mã đo và mã dựng báo cáo |
| `mo-hinh/final-xgb-20261223/` | Mô hình chính đã đóng băng, kèm mã băm |
| `khoa-luan/BAOCAO-KHOA-LUAN-2026-12-23-v7.docx` | Bản khóa luận v7 ngày 23/12, **chưa có** số liệu của đợt đánh giá này, B1 và B2 |

**Không nằm trong gói:** nhật ký thô, ở `eval-results/runs-raw/` trên máy chủ và ở kho riêng tư `kltn-data`, nhánh `eval-20261226`.
