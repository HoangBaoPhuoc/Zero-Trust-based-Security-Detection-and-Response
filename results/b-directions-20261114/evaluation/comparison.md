# So sánh các hướng B — development, chưa xác nhận độc lập

| Cấu hình | PR-AUC | Recall | FPR | CI ΔPR-AUC so với A mạnh |
|---|---:|---:|---:|---|
| A_strong | 1.0000 | 1.0000 | 0.0000 | [0.0, 0.0] |
| A_base+B_workload_object | 1.0000 | 1.0000 | 0.0000 | [-0.0, 0.0] |
| A_strong+B_reference | 1.0000 | 1.0000 | 0.0000 | [0.0, 0.0] |
| A_strong+B_request_graph | 1.0000 | 1.0000 | 0.0000 | [0.0, 0.0] |
| A_strong+B_workload_object | 1.0000 | 1.0000 | 0.0000 | [0.0, 0.0] |
| A_strong+B_all | 1.0000 | 1.0000 | 0.0000 | [0.0, 0.0] |
| A_strong+B_late_fusion | 1.0000 | 1.0000 | 0.0000 | [0.0, 0.0] |
| A_base+B_all | 1.0000 | 1.0000 | 0.0000 | [-0.0, 0.0] |
| A_base+B_request_graph | 1.0000 | 1.0000 | 0.0016 | [-0.0, 0.0] |
| A_base+B_late_fusion | 0.9972 | 0.9677 | 0.0000 | [-0.0112, 0.0] |
| A_base | 0.9836 | 0.9677 | 0.0024 | [-0.0461, 0.0] |
| A_base+B_reference | 0.9807 | 0.9677 | 0.0024 | [-0.0543, 0.0] |

Tất cả trial được báo; CI chưa hiệu chỉnh nhiều phép thử. Xếp hạng trên development không là bằng chứng xác nhận.
Đối chứng âm PR-AUC=0.0334; base rate=0.0240.