# Cải thiện nhóm B — 14/11/2026

Mục tiêu là kiểm tra xem danh tính workload và quyết định Zero Trust có bổ sung thông tin cho thống kê HTTP/user–object hay không. Không giảm năng lực của A để tạo chênh lệch. Đây là một thí nghiệm phát triển mới, chưa phải kết luận đạt đề cương.

## Thay đổi đã triển khai

- A giữ đủ 14 cột cơ sở của dự án, tính từ log Envoy đã khử trùng. A và A+B dùng cùng cách phân giải người dùng, cấu hình XGBoost, dữ liệu và cách hiệu chỉnh ngưỡng.
- Quyết định allow/deny của B chỉ lấy từ OPA; HTTP 401/403 không còn tự động trở thành PDP deny. Giữ riêng các hop OPA khác nhau trong cùng request.
- B bổ sung độ hiếm của cặp workload trong 30 phút/2 giờ, entropy cạnh và chuyển tiếp, độ mới/hiếm chuyển tiếp theo từng người dùng. Lịch sử dùng cho một cửa sổ chỉ tính đến thời điểm bắt đầu cửa sổ.
- Chỉ tính liên cloud khi biết cloud của cả hai SPIFFE ID. Không suy đoán danh tính từ IP. Trường hợp không biết được ghi nhận là thiếu dữ liệu; các cột kiểm tra độ phủ không đưa vào mô hình.
- Có đối chứng A+B không dùng các cột cloud để kiểm tra xem kết quả có phụ thuộc vào tín hiệu thiếu dữ liệu hay không.

Đây là phép so sánh tách nguồn mới; số của nó không thay thế trực tiếp bảng kết quả pipeline cũ. Phân giải người dùng vẫn dùng chung BFF/JWT và ghép request ID không mâu thuẫn; không có nghĩa hệ thống chỉ có HTTP đã tự biết hết user ID. Khử trùng HTTP theo `(user, request ID, method, path)`, giữ bản ghi sớm nhất; các retry dùng lại toàn bộ khóa này sẽ được gộp.

## Dữ liệu và quy trình

Quy trình cố định trong `docs/AB-FEATURE-PROTOCOL-2026-11-14.json`. Dùng 21 khúc hợp lệ đến c0022: fit c0001–c0013, hiệu chỉnh ngưỡng c0015–c0018, đánh giá phát triển c0021–c0022; c0014 và c0020 làm khoảng đệm. Chỉ dùng dương `train:*` để fit/hiệu chỉnh/chọn; không đọc bảng c0023 trở đi. Những dữ liệu test lịch sử đã từng được xem trước đây nên cần một đợt xác nhận mới.

Đã xử lý 3.906.661 dòng Envoy gắn người dùng còn 793.580 request HTTP theo khóa trên; 2.334.087 dòng OPA còn 2.333.957 quyết định/hop. Không phát hiện request ID bị ghép sang hai user khác nhau trong bước phân giải chung. Cần xem thêm thống kê độ phủ trong kết quả, không suy ra mọi log chưa ghép được đều đã đầy đủ.

A14 ở đây là baseline cơ sở của dự án. Candidate object-context đã thử trước đó có mở rộng nhóm A riêng và vẫn được giữ nguyên. Bảng mới không phải bằng chứng thắng baseline A mạnh nhất từng thử; không dùng việc bỏ các đặc trưng object-context để tuyên bố A+B có lợi.

Primary cố định là A+B_context ở cohort same-user lấy từ tập fit; all-user là kết quả phụ. Ngưỡng lấy từ âm của tập hiệu chỉnh, không chọn trên tập đánh giá. CI lấy mẫu lại theo lượt tấn công và khối âm `(user, 2 giờ)`; cửa sổ trượt không được coi là các mẫu độc lập.

## Kiểm chứng độc lập đã chuẩn bị

`ml/confirm_ab.py` khóa hash của model, đặc trưng, mã và quy trình; từ chối dữ liệu có thời điểm trước lúc khóa, không fit lại và không hiệu chỉnh lại ngưỡng trên dữ liệu xác nhận. `scripts/run_ab_confirmation.sh` chỉ đọc log của đợt xác nhận tương lai đã xếp hàng, không tạo tải mạng mới. Đợt này có burst mới và slow-drip mới; đánh giá riêng recall các biến thể chưa thấy.

Hai thí nghiệm object-context và tách nguồn A/B dùng chung đợt xác nhận đã cố định. Phải báo cáo cả hai; CI 95% là theo từng phép so sánh, chưa điều chỉnh kiểm định nhiều lần. Không lựa chọn mô hình thắng sau khi xem kết quả rồi gọi đó là xác nhận duy nhất.

## Kiểm tra kỹ thuật

12 kiểm thử mới đạt: tách nguồn A/B, deny đúng nguồn, khử trùng giữ hop, xử lý thiếu danh tính/cloud, lịch sử theo entity, bất biến trước dữ liệu tương lai, xung đột request ID, loại test trước khi đọc, cấm QA/nhãn/ID làm đặc trưng, từ chối xác nhận trước freeze, phát hiện thay đổi sau freeze. 8 kiểm thử hồi quy sẵn có cũng đạt.

Mô hình object-context đã khóa từ trước và các file trong manifest cũ giữ nguyên hash. Thí nghiệm mới chạy trên log cũ với ưu tiên CPU thấp; không sinh thêm request trong lúc đo overhead. Chưa thay model đang phục vụ.

## Đọc kết quả

Đã train và đánh giá xong 4 cấu hình trên cả hai scope; khóa mô hình và mã sau khi chạy, trước khi thu dữ liệu xác nhận. Kết quả chính trên same-user, gồm 1.292 cửa sổ (31 dương từ 6 lượt độc lập):

| Cấu hình | PR-AUC | Recall tại ngưỡng cố định | FPR | CI95 ΔPR-AUC so với A |
|---|---:|---:|---:|---|
| A | 0,9836 | 96,77% | 0,238% | — |
| A+B_core | 0,9816 | 96,77% | 0,159% | [-0,0092; 0,0016] |
| A+B_context (primary) | 0,9807 | 96,77% | 0,238% | [-0,0112; 0,0007] |
| A+B_context bỏ cloud (chẩn đoán) | 0,9839 | 96,77% | 0,238% | [-0,0041; 0,0055] |

**Chưa chứng minh được B mới cải thiện A.** Cả A và A+B_context bắt 30/31 cửa sổ dương, báo nhầm 3/1.261 cửa sổ âm. A+B_core báo nhầm 2/1.261 nhưng chưa có kiểm định riêng chứng minh giảm FPR. CI so với baseline số đối tượng cũng còn chạm 0. Đối chứng âm PR-AUC 0,0300 so với base rate 0,0240; đây là mô tả, không tự động kết luận đạt đối chứng âm.

Scope phụ all-user: A 0,9683, A+B_context 0,9684; CI vẫn chứa 0. Không đổi scope/recipe để chọn kết quả thuận lợi. Trên tập phát triển chính không có dương bị loại vì thiếu HTTP; subset có độ phủ SPIFFE/cloud >=90% chứa đủ 1.292 cửa sổ, nên chênh lệch ở đây không phải chỉ do thiếu danh tính/cloud.

Chẩn đoán: ở cohort chính, `b_pair_new_entity`, `b_xcloud_pair_new_entity` và `b_pair_rare_2h` đều hằng trên fit; các cột này vẫn bằng 0 trên selection. Mọi cửa sổ dương selection có PDP deny rate bằng 0. Cặp hiếm 30 phút và chuyển tiếp hiếm có biến thiên nhưng xuất hiện cả ở hành vi hợp lệ. `n_obj` vẫn có gain lớn nhất trong A+B_context (khoảng 0,529); gain chỉ mô tả mô hình, không chứng minh quan hệ nhân quả. Các dấu hiệu này cho thấy thêm phép biến đổi graph chưa đủ tạo thông tin bổ sung trên workflow hiện có.

Đã xếp hàng `ab-confirm-20261114`; trạng thái ban đầu `WAITING_FOR_FIXED_FUTURE_CAMPAIGN`. Phải chờ benchmark, quan sát 24 giờ và thu thập xác nhận đang xếp hàng trước đó, vì vậy hiện chưa có kết quả dữ liệu mới. Kết quả phát triển không đạt điều kiện chênh lệch không được đổi thành “đạt đề cương” dù recall/FPR tốt.

Bảng số phát triển: `results/ab-development-20261114/evaluation/ab-development.md`; chi tiết độ phủ, ngưỡng, feature audit và đối chứng: `ab-development.json` cùng thư mục.

Kết quả xác nhận sau freeze, khi có: `results/ab-confirmation-20261114/evaluation/confirmation.json`. Trạng thái hàng đợi: `results/ab-confirmation-20261114/stages.log`.

Ngay cả khi đạt số trên development, vẫn phải đạt recall/FPR, CI A+B−A và A+B−baseline, recall biến thể mới trên dữ liệu độc lập, đồng thời kiểm tra đối chứng âm, overhead và shadow theo đề cương. Nếu B vẫn không cải thiện, cần báo cáo trung thực và mở rộng workflow BOLA cùng hành vi hợp lệ đa đối tượng để kiểm tra đóng góp của danh tính/quan hệ; không hạ A hoặc đổi nhãn để tạo kết quả.
