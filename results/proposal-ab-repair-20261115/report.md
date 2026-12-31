# Kiểm tra A/B theo đề cương — bản sửa riêng

Development trên dữ liệu cũ; chưa phải xác nhận độc lập. Không đổi mô hình đang chạy.

A: HTTP và user–object từ Envoy. B chính: danh tính/cặp workload, PDP deny và cross-cloud từ OPA.
Cặp mới tính theo entity trước đầu cửa sổ; đây là lựa chọn hiện thực hóa được khai báo, không phải định nghĩa duy nhất của PDF.
B_context là bổ sung. B_workload_object không thuộc cấu hình chính.

## same-user

| Cấu hình | PR-AUC | Recall | FPR | CI95 ΔPR-AUC so với A |
|---|---:|---:|---:|---|
| A | 0.9836 | 0.9677 | 0.2379% |  |
| A+B_proposal | 0.9816 | 0.9677 | 0.1586% | [-0.0092, 0.0016] |
| A+B_context_secondary | 0.9807 | 0.9677 | 0.2379% | [-0.0112, 0.0007] |

Gates: {'recall_at_least_80': True, 'FPR_at_most_1': True, 'AB_exceeds_A_CI_positive': False, 'AB_exceeds_all_baselines': False}

## user

| Cấu hình | PR-AUC | Recall | FPR | CI95 ΔPR-AUC so với A |
|---|---:|---:|---:|---|
| A | 0.9683 | 0.9677 | 0.4341% |  |
| A+B_proposal | 0.9696 | 0.9677 | 0.4901% | [-0.0, 0.0043] |
| A+B_context_secondary | 0.9684 | 0.9677 | 0.4341% | [-0.0, 0.0002] |

Gates: {'recall_at_least_80': True, 'FPR_at_most_1': True, 'AB_exceeds_A_CI_positive': False, 'AB_exceeds_all_baselines': False}

Không suy luận sửa code bảo đảm B thắng A. Chỉ dùng dữ liệu bắt đầu sau freeze để xác nhận bản sửa.
Chưa nghiệm thu đủ lượt độc lập, biến thể, shadow và phạm vi hạ tầng chỉ từ bảng này.