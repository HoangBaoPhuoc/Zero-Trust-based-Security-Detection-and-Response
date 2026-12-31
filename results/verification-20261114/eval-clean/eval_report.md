# Kết quả đánh giá (v2, mô hình xgboost)

## Phạm vi `all`

Khúc: {'train': ['c0001', 'c0002', 'c0003', 'c0004', 'c0005', 'c0006', 'c0007', 'c0008', 'c0009', 'c0010', 'c0011', 'c0012', 'c0013', 'c0014', 'c0015', 'c0016', 'c0017', 'c0018'], 'val': ['c0020', 'c0021', 'c0022'], 'buffer': ['c0023'], 'test': ['c0024', 'c0025', 'c0026']}
Số mẫu: {'train': {'windows': 222637, 'pos': 1511, 'pos_runs': 115}, 'val': {'windows': 37768, 'pos': 249, 'pos_runs': 18}, 'test': {'windows': 37949, 'pos': 289, 'pos_runs': 20}}

> Phạm vi này còn chứa đường tắt theo LOẠI entity (kẻ tấn công so với service/user khác). Chỉ dùng làm kết quả khi `same-user` cho kết luận tương tự.

| Cấu hình | PR-AUC | Recall@FPR (oracle) | Recall@ngưỡng val | FPR@ngưỡng val | Recall theo lượt |
|---|---|---|---|---|---|
| baseline:deny_rate | 0.007 | 0.0 |  |  |  |
| baseline:n_obj_new | 0.0076 | 0.0 |  |  |  |
| A | 0.9275 | 0.9862 | 0.9896 | 0.0111 | 1.0 |
| A+B | 0.9827 | 1.0 | 1.0 | 0.0087 | 1.0 |

Độ trễ phát hiện A+B (giây, theo lượt): {'n_runs_detected': 20, 'median': 0.0, 'p90': 0.0, 'max': 0.0}

Đặc trưng quan trọng (A+B): {'n_obj': 3.4028, 'obj_dens': 2.354, 'rw_ratio': 1.4416, 'r30m_nobj_mean': 1.2251, 'edge_entropy': 1.012, 'r2h_deny_mean': 0.96, 'xcloud_ratio': 0.887, 'r2h_nobj_mean': 0.6117}

- recall A+B tại FPR 1% (ngưỡng chọn trên validation) ≥ 0,80: 1.0 (FPR thực 0.0087) → ĐẠT
- recall tại FPR cố định trên ROC test (oracle, không phải ngưỡng triển khai): 1.0 → ĐẠT
- A+B vượt A, CI 95% chênh PR-AUC không chứa 0: [0.0183, 0.1012] → ĐẠT
- A+B vượt baseline (n_obj_new), CI không chứa 0: [0.9484, 0.9913] → ĐẠT
- đối chứng âm ≈ base rate: 0.0044 vs 0.00762 → ĐẠT
- recall biến thể chưa thấy ≥ 0,70: 0.7071 (FPR thực 0.0086) → ĐẠT

## Phạm vi `user`

Khúc: {'train': ['c0001', 'c0002', 'c0003', 'c0004', 'c0005', 'c0006', 'c0007', 'c0008', 'c0009', 'c0010', 'c0011', 'c0012', 'c0013', 'c0014', 'c0015', 'c0016', 'c0017', 'c0018'], 'val': ['c0020', 'c0021', 'c0022'], 'buffer': ['c0023'], 'test': ['c0024', 'c0025', 'c0026']}
Số mẫu: {'train': {'windows': 66037, 'pos': 1511, 'pos_runs': 115}, 'val': {'windows': 11122, 'pos': 249, 'pos_runs': 18}, 'test': {'windows': 11181, 'pos': 289, 'pos_runs': 20}}

> Phạm vi này còn chứa đường tắt theo LOẠI entity (kẻ tấn công so với service/user khác). Chỉ dùng làm kết quả khi `same-user` cho kết luận tương tự.

| Cấu hình | PR-AUC | Recall@FPR (oracle) | Recall@ngưỡng val | FPR@ngưỡng val | Recall theo lượt |
|---|---|---|---|---|---|
| baseline:deny_rate | 0.023 | 0.0 |  |  |  |
| baseline:n_obj_new | 0.0258 | 0.01 |  |  |  |
| A | 0.9381 | 0.9066 | 0.9481 | 0.0141 | 1.0 |
| A+B | 0.9848 | 0.9862 | 0.9862 | 0.0094 | 1.0 |

Độ trễ phát hiện A+B (giây, theo lượt): {'n_runs_detected': 20, 'median': 0.0, 'p90': 0.0, 'max': 0.0}

Đặc trưng quan trọng (A+B): {'n_obj': 3.2046, 'r2h_deny_mean': 2.093, 'obj_dens': 1.8764, 'r30m_nobj_mean': 0.7149, 'r30m_deny_mean': 0.6068, 'xcloud_ratio': 0.5742, 'bytes_max': 0.5021, 'deny_rate': 0.4831}

- recall A+B tại FPR 1% (ngưỡng chọn trên validation) ≥ 0,80: 0.9862 (FPR thực 0.0094) → ĐẠT
- recall tại FPR cố định trên ROC test (oracle, không phải ngưỡng triển khai): 0.9862 → ĐẠT
- A+B vượt A, CI 95% chênh PR-AUC không chứa 0: [0.0119, 0.0868] → ĐẠT
- A+B vượt baseline (n_obj_new), CI không chứa 0: [0.9391, 0.9765] → ĐẠT
- đối chứng âm ≈ base rate: 0.0166 vs 0.02585 → ĐẠT
- recall biến thể chưa thấy ≥ 0,70: 0.59 (FPR thực 0.0092) → CHƯA ĐẠT

## Phạm vi `same-user`

Khúc: {'train': ['c0001', 'c0002', 'c0003', 'c0004', 'c0005', 'c0006', 'c0007', 'c0008', 'c0009', 'c0010', 'c0011', 'c0012', 'c0013', 'c0014', 'c0015', 'c0016', 'c0017', 'c0018'], 'val': ['c0020', 'c0021', 'c0022'], 'buffer': ['c0023'], 'test': ['c0024', 'c0025', 'c0026']}
Số mẫu: {'train': {'windows': 13756, 'pos': 1511, 'pos_runs': 115}, 'val': {'windows': 2165, 'pos': 249, 'pos_runs': 18}, 'test': {'windows': 2264, 'pos': 289, 'pos_runs': 20}}

| Cấu hình | PR-AUC | Recall@FPR (oracle) | Recall@ngưỡng val | FPR@ngưỡng val | Recall theo lượt |
|---|---|---|---|---|---|
| baseline:deny_rate | 0.1213 | 0.0 |  |  |  |
| baseline:n_obj_new | 0.1277 | 0.01 |  |  |  |
| A | 0.9922 | 0.9585 | 0.9585 | 0.0137 | 1.0 |
| A+B | 0.9955 | 0.9758 | 0.9827 | 0.0208 | 1.0 |

Độ trễ phát hiện A+B (giây, theo lượt): {'n_runs_detected': 20, 'median': 0.0, 'p90': 0.0, 'max': 240.0}

Đặc trưng quan trọng (A+B): {'n_obj': 4.0309, 'obj_dens': 3.0019, 'pct_4xx': 1.1817, 'r30m_nobj_mean': 1.0967, 'deny_rate': 0.6367, 'deny_count': 0.3824, 'xcloud_ratio': 0.3485, 'bytes_max': 0.3456}

- recall A+B tại FPR 1% (ngưỡng chọn trên validation) ≥ 0,80: 0.9827 (FPR thực 0.0208) → CHƯA ĐẠT
- recall tại FPR cố định trên ROC test (oracle, không phải ngưỡng triển khai): 0.9758 → ĐẠT
- A+B vượt A, CI 95% chênh PR-AUC không chứa 0: [0.0002, 0.0085] → ĐẠT
- A+B vượt baseline (n_obj_new), CI không chứa 0: [0.8261, 0.9113] → ĐẠT
- đối chứng âm ≈ base rate: 0.1222 vs 0.12765 → ĐẠT
- recall biến thể chưa thấy ≥ 0,70: 0.5188 (FPR thực 0.0116) → CHƯA ĐẠT

Mô hình đã đóng gói (Bước 5): `results/verification-20261114/model/bola_detector.joblib`
