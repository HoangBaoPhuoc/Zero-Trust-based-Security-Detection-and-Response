# Khai báo danh sách luật ngưỡng ứng viên — campaign v7 (18/11/2026)

Khai báo này được ghi và băm **trước khi** có bất kỳ cửa sổ calibration hoặc test nào của v7 (khúc nền đầu chưa đóng; không có dữ liệu điểm số nào đã được xem).

## Danh sách ứng viên (đầy đủ, không thêm bớt sau này)
Tất cả là luật ngưỡng không học máy, chỉ dùng cột HTTP của nhóm A (không dùng dữ liệu Zero Trust):

| Tên | Đại lượng |
|---|---|
| rule_request_rate | `n_req` |
| rule_deny_count | `pct_4xx * n_req` |
| rule_object_count | `n_obj` |
| rule_new_object_count | `n_obj_new` (object chưa từng thuộc tập truy cập của người dùng, chỉ dùng lịch sử trước cửa sổ) |
| rule_new_object_fraction | `frac_obj_new` |

## Quy tắc chọn
- Mỗi luật có ngưỡng lấy từ các cửa sổ âm của tập calibration tại FPR 1%.
- **Luật chính ("Rule (primary)") = luật có PR-AUC cao nhất trên tập calibration.** Chỉ dùng calibration; không dùng test.
- H2 (B hơn Rule) so với luật chính này. Mọi luật ứng viên còn lại được báo cáo trong cùng bảng.
- `rule_oa_foreign` (dùng nhãn quyền sở hữu của BFF/PDP) vẫn là luật phụ, báo riêng, không thuộc kết luận chính.

## Ràng buộc
- Không thêm, bớt hay đổi định nghĩa ứng viên sau khi calibration/test có điểm số.
- Không chọn lại luật chính sau khi xem kết quả test.
- Mã thực hiện: `ml/evaluate_v7.py` (`RULES`). Trước khi chấm test, băm cùng các file đánh giá khác.
