# Phát triển mô hình bằng dữ liệu trước test

**Chưa phải kết quả nghiệm thu. Không đọc c0023–c0026; không dùng dương holdout để chọn cấu hình.**

| Cấu hình | PR-AUC A | PR-AUC A+B | Recall A+B (burst) | FPR A+B | Đủ điều kiện trên development |
|---|---:|---:|---:|---:|---|
| reference | 0.9873 | 0.9873 | 0.9677 | 0.0016 | True |
| object_context | 1.0000 | 1.0000 | 1.0000 | 0.0000 | True |
| burst_thinning | 0.9836 | 0.9934 | 0.9677 | 0.0032 | True |
| context_and_thinning | 1.0000 | 1.0000 | 1.0000 | 0.0071 | True |

Chọn bằng validation: **object_context**.
CI development A+B − A: [0.0, 0.0] (cùng tập đã dùng chọn, không phải xác nhận).
Đối chứng âm PR-AUC: 0.0294; base rate: 0.0240.

Cần khóa cấu hình rồi kiểm trên dữ liệu mới, gồm cả biến thể chưa thấy, trước khi kết luận đạt.
Augmentation chỉ xấp xỉ tập con đối tượng ở mức đặc trưng; không được mô tả là lưu lượng slow-drip thật.