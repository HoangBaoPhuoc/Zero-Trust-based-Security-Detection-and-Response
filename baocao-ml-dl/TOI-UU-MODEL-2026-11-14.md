# Phát triển mô hình và kiểm chứng riêng — 14/11/2026

Đã hoàn thành chẩn đoán lỗi, triển khai đặc trưng mới, thử bốn cấu hình bằng
dữ liệu development, khóa một ứng viên và xếp hàng thu dữ liệu xác nhận mới.
**Chưa kết luận mô hình mới đạt toàn bộ đề cương.**

## 1. Nguyên nhân có bằng chứng

Nguồn: `results/model-development-20261114/diagnosis/`.

- Mô hình chính có 20 cửa sổ báo nhầm trên validation và 41 trên test cũ;
  **tất cả đều có nhãn benign_noise**, không phải tải N1 thuần.
- 16/20 và 32/41 cửa sổ đó chồng thời gian với N2 `role_mismatch`. Một cửa sổ
  có thể chạm nhiều loại nhiễu; số đếm này là tương quan thời gian, không khẳng
  định chỉ một nguồn gây ra toàn bộ cửa sổ.
- SHAP cho thấy `n_obj` và mật độ đối tượng góp phần tăng điểm ở các mẫu báo nhầm.
- Slow-drip bị bỏ sót trên test cũ: trung vị **1 đối tượng / 83 request nền**;
  slow-drip được phát hiện: **2 đối tượng / 18,5 request**. Burst train có
  trung vị **4 đối tượng**. Mô hình phụ thuộc mạnh vào độ rộng và mật độ burst.
- `n_obj_new` và các đặc trưng lịch sử của nó có trung vị 0: “chưa từng truy
  cập” không còn hữu ích khi tài khoản đã chạm các đối tượng từ nhiều giờ trước.

Đây là bằng chứng để ưu tiên sửa biểu diễn hành vi và hiệu chỉnh ngưỡng.
Chưa phải bằng chứng rằng thuật toán XGBoost hỏng hoặc thay thuật toán sẽ giải quyết được.

## 2. Những gì đã triển khai

`ml/object_context.py` bổ sung cho nhóm **A** tám tín hiệu từ các ID đã quan sát:

- Số đối tượng và số UUID khác nhau trong 30 phút / 2 giờ gần nhất.
- Số đối tượng và số UUID ở cửa sổ hiện tại chưa xuất hiện trong lịch sử
  30 phút / 1 giờ **trước đầu cửa sổ**.

Không đưa username, UUID cụ thể, run_id hoặc nhãn vào mô hình. Không gọi các
ID ít gặp là “đối tượng thuộc người khác”: lịch sử truy cập không chứng minh
quyền sở hữu. Các đặc trưng dùng đúng dữ liệu trước thời điểm đóng cửa sổ;
request hiện tại không tự làm đối tượng của nó trở thành quen thuộc.

`ml/develop_candidate.py` có các thay đổi về cách đánh giá:

- Chọn ngưỡng bằng một tập calibration riêng với tail 0,5%, dùng ngưỡng cao
  nhất giữa các khúc đủ mẫu. Đây là dự phòng cho biến động phân phối; **không
  bảo đảm** FPR của dữ liệu tương lai sẽ ≤1%.
- Xử lý các điểm float32 trùng tại phân vị để phép so `>=` không tự làm tăng
  số báo nhầm trên calibration.
- Loại cửa sổ không nằm trọn trong khúc valid.
- Giữ nguyên siêu tham số XGBoost chọn sạch từ trước, không chạy một lưới mới.
- Thử thêm augmentation ở mức tập con đối tượng, giữ nguyên tải nền và nhóm B.
  Đây chỉ là xấp xỉ ở mức đặc trưng, không phải log slow-drip thật.

Không sửa các file đang được đợt đo dài sử dụng hoặc thay mô hình mặc định.

## 3. Giao thức chọn cấu hình

Đã ghi trước các phép thử trong
`docs/MODEL-DEVELOPMENT-PROTOCOL-2026-11-14.json`.

| Tập | Khúc | Cửa sổ dùng đánh giá | Dương burst | Lượt burst |
|---|---|---:|---:|---:|
| Fit | c0001–c0013 | 8.852 | 207 | 42 |
| Calibration | c0015–c0018 | 2.642 | 65 | 14 |
| Chọn cấu hình | c0021–c0022 | 1.292 | 31 | 6 |

c0014 và c0020 làm khoảng đệm; c0019 là khúc aborted. Không nạp file
c0023–c0026 vào chương trình chọn cấu hình. Không dùng dương `holdout:*` để
fit, chọn ngưỡng hoặc xếp hạng. Phạm vi chính same-user gồm ba tài khoản xác
định từ fit, không lấy danh sách tài khoản tấn công từ tập xác nhận tương lai.

Lưu ý: test cũ đã được dùng chẩn đoán và ảnh hưởng ý tưởng phát triển. Không
được dùng lại nó rồi gọi là kết quả xác nhận độc lập của các thay đổi này.

## 4. Kết quả development

Nguồn đầy đủ: `results/model-development-20261114/candidates/selection.json`.

| Cấu hình | PR-AUC A | PR-AUC A+B | Recall burst A+B | FPR A+B |
|---|---:|---:|---:|---:|
| Reference, hiệu chỉnh mới | 0,9873 | 0,9873 | 96,77% | 0,159% |
| **Object context** | **1,0000** | **1,0000** | **100%** | **0%** |
| Giảm tập đối tượng của burst | 0,9836 | 0,9934 | 96,77% | 0,317% |
| Object context + augmentation | 1,0000 | 1,0000 | 100% | 0,714% |

Theo quy tắc chọn trước, ứng viên được chọn là **object_context**: bắt 31/31
cửa sổ burst và 0/1.261 cửa sổ âm bị báo nhầm. Đây chỉ là 6 lượt burst và các
cửa sổ chồng lấn; không diễn giải như hàng nghìn quan sát độc lập.

**Điểm chưa đạt bằng chứng:** A và A+B của ứng viên cùng PR-AUC 1,0 trên tập
này, CI development A+B−A là [0; 0]. Vì vậy **chưa chứng minh được đóng góp
bổ sung của B cho ứng viên mới**. Không giảm chất lượng nhóm A hoặc đổi cách
phân nhóm đặc trưng để cố tạo ra chênh lệch.

Đối chứng âm development: PR-AUC 0,0294 so với base rate 0,0240. Chưa có số
recall slow-drip hoặc FPR trên dữ liệu mới của ứng viên.

## 5. Khóa mô hình và xác nhận mới

Đã lưu:

- `results/model-development-20261114/candidates/candidate.joblib`: ứng viên A+B.
- `comparators.joblib`: A cùng giao thức và đối chứng âm, fit trước khi thu dữ liệu mới.
- `confirmation-freeze.json`: SHA256 của mô hình, mã, cách sinh dữ liệu và ngưỡng.

Thời điểm freeze: **2026-11-14 12:54:51 UTC**. Không refit, chọn lại cấu hình
hoặc điều chỉnh ngưỡng trong chương trình xác nhận. Chương trình từ chối dữ
liệu trước thời điểm freeze và từ chối mã/mô hình khác hash.

Đã khởi chạy tmux **`model-confirm-20261114`** lúc **12:56:59 UTC**. Hiện chờ
`thesis-verify-20261114` hoàn tất benchmark, cross-cloud và shadow N1-only
24 giờ; không phát traffic tấn công trong lúc chờ.

Sau đó script tự thực hiện:

1. Kiểm preflight, policy hoàn nguyên, đủ 15 nạn nhân.
2. Thu **4 khúc × 2 giờ** vào `results/model-confirmation-20261114/`.
   Khúc đầu là cổng chất lượng; lỗi thì dừng, không tự thu bù hoặc nới ngưỡng.
3. Giữ N1/N2, ba tài khoản luân phiên, 30 phút đầu mỗi khúc chỉ có nền.
   Kiểm N1 non-200 ≤1%, log hai cloud liên tục và đủ ba luồng export.
4. Kiểm burst 5 nạn nhân và hai biến thể giữ riêng mới: 5 nạn nhân/20 phút,
   7 nạn nhân/40 phút (thời lượng danh nghĩa, thực tế có jitter).
   Định nghĩa riêng ở `docs/candidate-confirmation-split-2026-11-14.json`;
   không thay `policy/variant-split.yaml` của đợt cũ.
5. Sinh đúng cửa sổ 300/60 giây, tính lịch sử nhân quả; đánh giá mô hình đã
   khóa cùng A, hai baseline và đối chứng âm. Báo recall, FPR thực, recall
   holdout và CI chênh PR-AUC; không tự triển khai ứng viên dù kết quả tốt.

Kết quả sẽ được ghi vào
`results/model-confirmation-20261114/evaluation/confirmation.json`.
Các gate số học không thay thế việc đọc đối chứng âm, kiểm nhãn và giới hạn
thống kê của một đợt xác nhận ngắn. Nếu CI vẫn chứa 0 hoặc slow-drip chưa
đạt thì giữ nguyên kết quả; không chọn ngược cấu hình theo tập xác nhận.

## 6. Kiểm thử và theo dõi

Sáu kiểm thử hồi quy của phần phát triển đều qua: tính nhân quả, biên thời
gian, lịch sử theo từng user, khoảng trống, float32 ties, giữ tín hiệu nền/B
khi augmentation, không mở test cũ để chọn, từ chối dữ liệu cũ khi xác nhận.
Hai kiểm thử acceptance của phiên trước vẫn được giữ riêng.

Đã kiểm cú pháp Python, bash, các khối Python nhúng, và dry-run đầy đủ ba
biến thể confirmation. Dry-run không phát traffic hay ghi attack vào sổ thu.

```bash
cat results/model-confirmation-20261114/stages.log
tail -n 20 results/model-development-20261114/confirmation-runner.log
tmux attach -t model-confirm-20261114
```

Ứng viên có đặc trưng context mới nên không nạp thẳng vào `ml/score.py` cũ.
Chỉ làm adapter online và xem xét triển khai sau khi có kết quả xác nhận;
cần chứng minh parity giữa đặc trưng offline và online trước khi chốt báo cáo cuối.
