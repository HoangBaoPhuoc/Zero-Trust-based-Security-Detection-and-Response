# Kiểm chứng đề cương — 14/11/2026

Đã kiểm trên repo và hai cụm sống, không chỉ đọc các báo cáo tháng 10.
Kết luận hiện tại: hạ tầng và pipeline chạy được; dữ liệu đủ quy mô;
A+B vượt A trên phép chia chính. **Chưa đủ điều kiện kết luận toàn bộ đề cương đạt.**

Mốc mã nền: `254e1056305540951d59e77a2a917dbf7961e4d5`, nhánh
`feat/phase-c-freeze-gate2`. Repo có nhiều thay đổi chưa commit trước phiên này.
Không checkout, reset, commit hay push các thay đổi đó. Không ghi đè dữ liệu cũ
hoặc mô hình mặc định trong `ml/model/`.

## 1. Bằng chứng đã kiểm

Thư mục kết quả: [`results/verification-20261114/`](../results/verification-20261114/).

| Hạng mục | Kết quả | Bằng chứng |
|---|---|---|
| Kết nối hai cụm | AWS 3/3 node Ready, OpenStack 3/3 Ready; Loki và incident-analyzer HTTP 200 | Kiểm bằng kubectl và /health |
| Dữ liệu | 25 khúc valid, 1 aborted, **154,1735 giờ** | `dataset-audit.json` |
| Lượt độc lập | **416 lượt** trong khúc valid, không trùng run_id; **161 BOLA** | `dataset-audit.json` |
| Phân bổ BOLA | testuser01=54, testuser02=54, merchant01=53; đủ 8 biến thể | `dataset-audit.json` |
| Tài sản dữ liệu | Đủ 3 luồng log thô ở cả 25 khúc; 25 bảng v2; không có dòng JSON lỗi trong sổ thu | `dataset-audit.json` |
| Đăng nhập | Cả 3 tài khoản gọi dashboard HTTP 200 | `login.log` |
| BFLA | 4/4 HTTP 403, có 4 dòng bff-audit rbac_denied | `bfla.log` |
| Lateral movement | 5/5 HTTP 403, có 5 dòng deny tại PDP | `lateral.log` |
| Chứng chỉ và posture | Cert tốt 200; không cert và CA lạ lỗi TLS; posture xấu ghi bị 403, có device_trust_denied | `posture.log` |
| Trích đặc trưng | Selftest 53 cửa sổ, 5 attack; nhận được cookie và JWT | `ml/features_v2.py selftest` |
| Chấm điểm sống | Đọc được Loki thật; sau sửa chỉ chấm user, có cờ warmup | `score-fixed.log`, `shadow-fixed/` |
| Tích hợp evidence | Tạo evidence, gắn risk-score, 65 dòng bằng chứng; thư thử tới MailHog nội bộ, không gửi tới người ngoài | `incident-integration.json` |
| Đo hiệu năng nhỏ | 20 mẫu/cấu hình, 5 warmup; mọi request 200; cận trên overhead p99 **18,73 ms** | `perf-smoke.json` |
| Hoàn nguyên phép đo nhỏ | Policy workshop có lại; direct access grants Keycloak tắt lại | `perf-smoke.json`: reverted_ok |

Kiểm đếm chỉ xác nhận quy mô và sự hiện diện của file, không thay thế kiểm tra
chất lượng nhãn. 161 lượt BOLA trong sổ thu khác 153 lượt trong các tập
train/validation/test vì phép đánh giá còn lọc cửa sổ và bỏ khúc đệm/warmup.

## 2. Đánh giá chạy lại với bộ tham số chọn sạch

Lệnh:

```bash
ZT_XGB_PARAMS=results/final/param_select_clean/chosen.json \
  ~/ml-venv/bin/python ml/evaluate.py \
  --features 'results/final/features_v2/*.csv.gz' \
  --out results/verification-20261114/eval-clean \
  --save-model --model-out results/verification-20261114/model
```

300 cây, depth=4, min_child_weight=10, learning_rate=0,05,
subsample=0,8, colsample_bytree=0,6; lịch sử bật; hist2 và xuser tắt.
Giữ nguyên phép chia thời gian và khúc đệm. Không thử lưới mới hoặc chọn
tham số để tối ưu kết quả test trong phiên này.

| Phạm vi | PR-AUC A | PR-AUC A+B | CI 95% ΔPR-AUC | Recall tại ngưỡng val | FPR test | Recall biến thể chưa thấy / FPR |
|---|---:|---:|---|---:|---:|---|
| all | 0,9275 | 0,9827 | [0,0183; 0,1012] | 1,0000 | 0,87% | 0,7071 / 0,86% |
| user | 0,9381 | 0,9848 | [0,0119; 0,0868] | 0,9862 | 0,94% | 0,5900 / 0,92% |
| same-user | 0,9922 | 0,9955 | [0,0002; 0,0085] | 0,9827 | **2,08%** | **0,5188 / 1,16%** |

A+B vượt A có CI dương trên phép chia này. Tuy nhiên, ở phạm vi kiểm shortcut
same-user, ngưỡng triển khai chưa giữ FPR ≤1% và biến thể chưa thấy chưa đạt 70%.
Recall oracle trên ROC test của mô hình chính same-user là 0,9758 tại FPR 1%;
đây là chỉ số phân biệt trên test, không phải hiệu năng ở ngưỡng triển khai.

**Phân biệt hai phép đo:** mô hình chính train cả burst và slow-drip trong các
khúc train. Chỉ nhánh `unseen_variant` mới bỏ slow-drip khỏi train. Không mô tả
toàn bộ bảng chính là “train chỉ burst”. `eval-clean/eval_result.json` nay ghi
phân bố biến thể dương theo từng tập, tham số, cờ đặc trưng và SHA256 đầu vào.

Các thí nghiệm cũ đã xem nhiều lần cùng test và dùng slow-drip validation để
chọn tăng cường/làm mượt. Vì vậy số 0,733 hoặc 0,871 từ các bản đó là kết quả
thăm dò; không dùng để thay thế phép kiểm biến thể chưa thấy nghiêm ngặt.

## 3. Sửa mã và kiểm chứng triển khai

- `ml/evaluate.py`: không ghi đạt vận hành chỉ vì recall cao khi FPR test
  vượt ngưỡng; báo oracle riêng; thêm FPR của biến thể chưa thấy và provenance.
- `ml/score.py`: mô hình user/same-user không chấm workload như waf/opa;
  cửa sổ thiếu lịch sử tối thiểu được ghi warmup, không phát cảnh báo;
  nhật ký ghi đúng ngưỡng override; dọn file kéo log tạm sau mỗi chu kỳ.
  same-user là cohort chẩn đoán offline, còn shadow chấm người dùng nói chung;
  chưa được giả định hai phân phối có cùng FPR.
- `tests/crapi_bfla.sh`: yêu cầu mọi phép thử bị chặn, thay cho chấp nhận 3/4.
- `tests/crapi_lateral_movement.sh`: yêu cầu mọi phép thử trả 403;
  không xem mất kết nối `000` là bằng chứng OPA đã chặn.
- `tests/perf_overhead.py`: pod phụ lấy JWT sống tối đa 24 giờ thay vì 1 giờ;
  một lượt 2.050 request/cấu hình với ~2,1 giây/request vượt tuổi thọ cũ.
  Pod phụ vẫn được xóa ở teardown.
- `tests/audit_thesis_dataset.py`: kiểm đếm dữ liệu có thể chạy lại.
- `tests/test_ml_acceptance.py`: hai kiểm thử hồi quy qua, kiểm lỗi FPR và
  biên chấm điểm user/warmup/ngưỡng override.

### crapi-web: đóng ngoại lệ đã xác định

Đã áp AWS: PeerAuthentication của web chuyển STRICT; thêm CUSTOM OPA cho web;
thêm đúng principal `ztlab.local/aws/crapi-web` được gọi cổng 9191 của PDP.
Giữ tên PeerAuthentication cũ `crapi-web-permissive` để nâng cấp tại chỗ;
trường mode hiện là STRICT. Không sửa Rego hoặc `policy/variant-split.yaml`.

Kiểm tra sau khi Istio đồng bộ: BFF→web HTTP 200, gateway→frontend HTTP 200;
plaintext từ uid proxy bị reset; community→web ngoài quyền HTTP 403.
Log OPA xác nhận bff→crapi-web được phép. Xem `web-hardening-final.json`,
`web-gateway.log` và các manifest riêng trong thư mục kiểm chứng.

Đây là thay đổi ngày 14/11 sau đợt thu: không áp ngược kết luận cấu hình mới
lên dữ liệu 31/10–8/11. Thí nghiệm mới phải ghi cấu hình hiện tại riêng.

## 4. Đang đo dài

Đã khởi chạy tmux **`thesis-verify-20261114`**, bằng
`scripts/run_thesis_verification.sh`. Trình tự tự động:

1. 2.000 request + 50 warmup mỗi cấu hình; lưu `perf-formal.json` và xác nhận
   hoàn nguyên. Do ứng dụng mất ~2,1 giây/request, phần này mất vài giờ.
2. Sinh và đo traffic cross-cloud riêng; lưu `crosscloud.json`.
3. N1 và shadow trong 24 giờ, không sinh tấn công, không `--post`; lưu riêng
   dữ liệu quan sát, không bổ sung vào tập train/test cũ.
4. Ghi số cửa sổ/cảnh báo, trạng thái kết thúc và chất lượng N1. Không tự coi
   tỉ lệ cảnh báo là FPR trước khi xác nhận nhãn, coverage và không có traffic
   tấn công ngoài kế hoạch.

```bash
tmux attach -t thesis-verify-20261114
tail -n 20 results/verification-20261114/stages.log
tail -n 20 results/verification-20261114/perf-formal.log
```

Phép đo hiệu năng tạm bỏ policy workshop trong pha mtls_only và tự phục hồi.
Không chạy campaign/chặn truy cập nghiệm thu đồng thời với pha baseline đó.
Trạng thái bắt đầu: `2026-11-14T12:26:38Z`. Chưa có kết quả đo dài khi viết báo cáo này.

## 5. Các điều kiện chưa được giải quyết

1. **FPR same-user và tổng quát hóa:** không chỉnh ngưỡng/siêu tham số theo
   test đã xem. Khóa giao thức trước một đợt dữ liệu xác nhận độc lập; nếu
   nghiên cứu thêm đặc trưng hoặc augmentation, dùng dữ liệu phát triển và
   khai báo các thay đổi, giữ tập xác nhận riêng. Không bảo đảm trước mô hình
   sẽ đạt hoặc A+B luôn thắng A.
2. **Phạm vi “100%” của hạ tầng:** còn OPA 8181 PERMISSIVE cho GET /health,
   datastore không sidecar và posture xấu chỉ bị chặn thao tác ghi. Kịch bản
   posture hiện bị chặn ở BFF trước khi tới PDP. Không dùng phép thử đó để
   tuyên bố mọi truy cập posture xấu đều bị PDP chặn. Cần đối chiếu phạm vi
   lời gọi nội bộ và chính sách với GVHD, hoặc sửa thiết kế và kiểm lại.
3. **Hiệu năng và shadow:** 18,73 ms ở 20 mẫu chỉ là smoke test. Chờ lượt lớn,
   số đo cross-cloud và quan sát shadow; đo so sánh lúc bật/tắt scorer nếu cần
   kết luận ảnh hưởng tài nguyên. Không suy ra “không ảnh hưởng giao dịch” chỉ
   từ việc scorer nằm ngoài đường đồng bộ.
4. **Lưu dấu vết:** chốt cấu hình và code hash sau các sửa đổi, phân biệt các
   lần đánh giá thăm dò với kết quả xác nhận. Báo cáo và dữ liệu ở đây chưa
   được tự động công bố, commit hay thay thế bản khóa luận hiện có.
