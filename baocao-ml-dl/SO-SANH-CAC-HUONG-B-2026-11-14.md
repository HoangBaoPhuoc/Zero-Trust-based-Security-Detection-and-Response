# Thử các hướng B và lựa chọn hướng tiếp tục — 14/11/2026

## Kết luận hiện tại

Đã triển khai và chạy 12 cấu hình chính, 4 đối chứng HTTP theo endpoint/object và 2 đối chứng HTTP cùng mốc quan sát 5 giây. **Workload–object là hướng B gọn và có kết quả vận hành tốt nhất khi ghép với A cơ sở trong selection**, nhưng **chưa hướng nào vượt A mạnh**. Chưa đủ bằng chứng kết luận đóng góp thực sự của B hoặc đạt tiêu chí A+B > A trong đề cương.

Hướng quyền trên object đã có bộ đọc/kiểm tra bằng chứng và kiểm thử; pilot ứng dụng thật đã xếp hàng. Hiện chưa có nguồn quyền object đầy đủ để train và so sánh hướng này một cách hợp lệ. Không dùng danh sách victim, nhãn attack hoặc giả định “không phải owner = bị cấm” làm dữ liệu B.

## Đã thử những gì

Tất cả model dưới đây dùng dữ liệu phát triển đến c0022, cùng cohort same-user từ fit, chỉ dương `train:*`, cùng cấu hình XGBoost và cách chọn ngưỡng từ calibration. Không đọc test c0023 trở đi để chọn model. Fit 8.851 cửa sổ/42 lượt dương; calibration 2.641 cửa sổ/14 lượt dương; selection **1.292 cửa sổ, 31 dương từ 6 lượt độc lập, 1.261 âm**.

A cơ sở gồm 14 đặc trưng HTTP/user–object. A mạnh thêm 8 đặc trưng lịch sử object từ **cùng nguồn HTTP Envoy chuẩn hóa**, không lấy OPA/BFF làm số đếm. Hai A đều giữ đầy đủ thông tin của mình; không hạ A để tạo chênh lệch.

| Cấu hình với A cơ sở | PR-AUC | Bắt được / 31 | Báo nhầm / 1.261 | Nhận xét |
|---|---:|---:|---:|---|
| A cơ sở | 0,9836 | 30 | 3 | Mốc đối chiếu |
| B reference, ghép cột | 0,9807 | 30 | 3 | Không cải thiện |
| B graph theo từng request | ≈1,0000 | 31 | 2 | Có cải thiện số điểm nhưng chưa đạt CI dương |
| B tương tác workload–object, 5 cột | 1,0000 | 31 | 0 | Gọn nhất trong các cách ghép B đạt các số này |
| Toàn bộ B ghép chung | ≈1,0000 | 31 | 0 | Không có lợi ích thêm so với 5 cột tương tác |
| Kết hợp điểm A/B qua logistic OOF | 0,9972 | 30 | 0 | Giảm báo nhầm nhưng chưa cứu mẫu bỏ sót |

**A mạnh đứng riêng đạt PR-AUC 1,0, bắt 31/31 và báo nhầm 0/1.261.** Ghép B reference, graph, workload–object, toàn bộ B hoặc kết hợp điểm với A mạnh đều vẫn đạt cùng các số đó. CI95 ΔPR-AUC so với A mạnh là [0;0], không chứng minh hơn A. Bảng đầy đủ cả 12 cấu hình: `results/b-directions-20261114/evaluation/comparison.md`.

Các CI so với A cơ sở cũng còn chạm 0; selection chỉ có 6 lượt độc lập. Đây là tìm phương pháp trên development, có nhiều trial và CI chưa hiệu chỉnh nhiều lần; không gọi số điểm tốt nhất là kết quả xác nhận.

## Các cách triển khai

### Graph theo request

Nhóm theo user/request ID, giữ các cạnh SPIFFE nguồn–đích, điều kiện hóa lịch sử theo method và endpoint chuẩn hóa. Không nối các request đồng thời chỉ vì timestamp gần nhau; không gọi thứ tự sự kiện là quan hệ cha–con. Chốt quan sát ở `first_event + 5 giây`, chỉ lấy sự kiện trước mốc đó, rồi tổng hợp vào cửa sổ 5 phút theo mốc cố định. Không nhìn sự kiện tương lai để xác định khi nào trace hoàn tất.

Đã dựng trên 21 khúc. Audit gồm 3.649.258 lượt sự kiện vào nhóm request, chỉ 2 sự kiện đến quá mốc 5 giây, không có sự kiện thiếu request ID trong phần đã ghép user. Số audit có thể tính lại phần lịch sử mang qua biên khúc; không phải số request độc lập. `rb_mean_branching` hằng trong fit; không phải mọi cột mới đều mang thông tin.

### Tương tác workload–object

5 cột: tỷ lệ binding object/route mới trong 2 giờ, tỷ lệ object đã biết nhưng qua route mới, tỷ lệ object có nhiều source, entropy cạnh gắn object, tỷ lệ binding object đi qua cloud. Dùng SPIFFE đã quan sát và lịch sử trước cửa sổ, không đưa raw UUID/user/request ID vào model.

Trong model A cơ sở+B tương tác, gain cao nhất thuộc tỷ lệ binding object cross-cloud (~0,317), sau đó số object của A (~0,241) và entropy cạnh gắn object (~0,231). Gain là mô tả model, không chứng minh quan hệ nhân quả hay tính không thể suy từ HTTP.

Các tỷ lệ tương tác không xác định ở khoảng 88,4% cửa sổ selection vì không có binding object quan sát được; tỷ lệ “object đã biết qua route mới” thiếu khoảng 93,4%. Đây không tự động là thiếu SPIFFE, mà chủ yếu là không có ngữ cảnh object phù hợp. Cần kiểm tra dependence vào missingness/loại workflow và không gắn nhãn “B bất thường” cho mọi trường hợp thiếu dữ liệu.

### Kết hợp điểm A/B

Học logistic regression từ logit điểm A/B trên dự đoán out-of-time: fit c0001–c0006, đệm c0007, dự đoán c0008–c0010; fit đến c0009, đệm c0010, dự đoán c0011–c0013. Không dùng dự đoán trên chính dữ liệu fit để huấn luyện bộ kết hợp. Calibration và selection giữ riêng. Cách này chưa tốt hơn tương tác workload–object trong development hiện tại.

## Đối chứng quan trọng: thông tin HTTP và mốc thời gian

Đã thử thêm 4 model dùng hai cột **chỉ từ HTTP**: tỷ lệ truy cập object ở namespace `/identity/` và entropy endpoint của các lượt có object. Không dùng SPIFFE, quyết định OPA hoặc timestamp OPA để tạo các cột đối chứng này. A cơ sở+đối chứng đạt PR-AUC 0,9859; thêm B tương tác lên 1,0 nhưng CI vẫn chạm 0. Với A mạnh, cả hai đều đạt 1,0. File: `results/b-directions-20261114/http-controls/controls.json`.

Khi xem mẫu A cơ sở bỏ sót, HTTP chỉ có **1 object trong cửa sổ**, nhưng 30 phút gần nhất có 3 object; 2 request object nằm khoảng **1,117 giây và 0,373 giây trước đầu cửa sổ**, request còn lại nằm 0,262 giây sau đầu cửa sổ. Do chốt graph trễ 5 giây, B mang cả các request ngay trước biên sang cửa sổ này. A mạnh có lịch sử object nên cũng phát hiện được.

Vì vậy đã thêm 2 đối chứng HTTP **cùng độ trễ 5 giây** và lịch sử object/route, không đọc bất kỳ event OPA nào:

| Đối chứng | PR-AUC | Bắt được / 31 | Báo nhầm / 1.261 |
|---|---:|---:|---:|
| A cơ sở + HTTP cùng mốc 5 giây | ≈1,0000 | 31 | 4 |
| A mạnh + HTTP cùng mốc 5 giây | 1,0000 | 31 | 0 |

**Việc cứu mẫu bỏ sót và tăng PR-AUC chưa thể quy riêng cho danh tính Zero Trust.** B tương tác có ít báo nhầm hơn đối chứng HTTP trễ ở các ngưỡng calibration đã khóa, nhưng chưa có bằng chứng thống kê độc lập cho khác biệt FPR đó. Không gọi tác dụng của lịch sử object/mốc thời gian là đóng góp của SPIFFE. File: `results/b-directions-20261114/timing-control/result.json`.

## Hướng quyền object: đã làm đến đâu

`ml/entitlement_observer.py` nhận bằng chứng từ ứng dụng/dịch vụ phân quyền, có thời điểm quan sát và hạn hiệu lực; trả ALLOW/DENY/UNKNOWN. Chỉ cho DENY khi có policy quyền đầy đủ theo action và version; ownership hoặc bằng chứng tạo object chỉ cho grant dương, không suy ra cấm người khác. Bằng chứng tương lai/hết hạn/xung đột không được dùng để đoán DENY; nguồn attack runner bị từ chối.

Log/policy hiện tại chưa có snapshot quyền chia sẻ/ủy quyền đầy đủ trên từng object. Vì vậy chưa train model với quyền object và chưa gán số PR-AUC cho hướng này. Kết quả unit test là kiểm tra bộ đọc bằng chứng, không phải kiểm chứng phát hiện tấn công thật.

Đã viết và kiểm thử offline pilot mới qua mTLS Gateway/BFF: xác minh xe của từng tài khoản từ ứng dụng; mỗi user tạo hai mechanic report trên xe của mình; đọc nhiều report hợp lệ; thử enumerate quanh ID report của chính mình. Chỉ xác nhận BOLA khi trả 200 và VIN khớp report đã xác minh của người khác. 404/403, mã lỗi hoặc report chưa xác minh không được gọi là BOLA thành công hay benign. Không gửi attack marker, không gọi cổng bypass.

Pilot chỉ chạy **sau** các campaign/quan sát đã khóa; đang chờ trong tmux `b-workflow-pilot-20261114`. Callback workshop→workshop có thể bị service ACL hiện tại chặn; nếu vậy pilot dừng và lưu log thật, không tự đổi policy hoặc dùng đường vòng. Đây là một kiểm tra tính khả thi cần dữ liệu thật, chưa phải campaign ML hoặc chứng minh B thắng A.

## Hướng phù hợp nhất và việc đã xếp hàng

Để tiếp tục nghiên cứu trong phạm vi đề cương: **ưu tiên tương tác workload–object, luôn kèm A mạnh và đối chứng thời gian HTTP**, rồi kiểm tra trên workflow BOLA khác và hành vi hợp lệ đa object. Không cần thêm toàn bộ B chỉ để tăng số cột; graph theo request là nền trích xuất phù hợp hơn chuỗi timestamp trộn request. Chưa có cơ sở chuyển sang GNN/Transformer hay giảm đặc trưng A.

Nguồn quyền object có cơ chế trực tiếp hơn với BOLA, nhưng cần bổ sung authority nghiệp vụ và baseline luật; là hướng mở rộng, không tự đổi phạm vi gốc. Session hijack/BFLA/lateral/posture xấu không được đưa vào để làm đẹp kết quả BOLA.

Đã khóa 12 model chính+4 đối chứng HTTP, và khóa riêng 2 model đối chứng thời gian, trước dữ liệu xác nhận mới. Tất cả recipe sẽ được báo, không chọn lại winner sau khi xem xác nhận. Chưa đổi model đang phục vụ, policy hoặc model/ngưỡng/campaign đã khóa trước đó.

| Tác vụ | Trạng thái khi lập báo cáo | Nơi đọc kết quả khi xong |
|---|---|---|
| So sánh 12 model +4 đối chứng trên campaign tương lai đã cố định | Chờ `AB_CONFIRMATION_FINISHED`; không sinh tải | `results/b-directions-confirmation-20261114/evaluation/comparison.json` |
| Đối chứng HTTP cùng thời gian trên cùng dữ liệu mới | Chờ so sánh trên; không fit/calibrate lại | `results/b-directions-confirmation-20261114/timing-control/evaluation/result.json` |
| Pilot mechanic-report + bằng chứng quyền object | Chờ các campaign đã khóa hoàn tất; chưa gửi request | `results/b-directions-20261114/live-pilot/pilot.json` hoặc `failure.json` |

Tác vụ nguồn hiện vẫn đang đo overhead, sau đó còn 24 giờ shadow và campaign xác nhận 8 giờ. Chưa có kết quả future/pilot; không hứa giờ hoàn tất vì phụ thuộc chất lượng và các gate thực tế.

## Kiểm tra và tái lập

Protocol chính của suite: `docs/B-DIRECTIONS-PROTOCOL-2026-11-14.json`. Đối chứng HTTP bổ sung và đối chứng thời gian được ghi rõ là chẩn đoán post-hoc, không trình như giả thuyết có trước kết quả development. Freeze mới nằm ở `results/b-directions-20261114/evaluation/freeze.json`; các manifest cũ giữ nguyên.

Đã kiểm tra tách nguồn, request đồng thời, deadline/biên cửa sổ, dữ liệu tương lai, query ID không vào khóa route, temporal OOF/buffer, không dùng raw ID/QA/nhãn làm input, bằng chứng quyền không đầy đủ, xác nhận VIN và từ chối dữ liệu trước freeze. Có smoke integration bằng timestamp tổng hợp cho toàn bộ 16 artifact chính/HTTP; xóa output tạm và không coi đó là dữ liệu xác nhận thật.

**43 unit test đều đạt.** Log kiểm thử: `results/b-directions-20261114/tests-after-dependency.log`. Venv ML ban đầu thiếu PyYAML khi import module kiểm tra policy có sẵn; đã thêm riêng PyYAML 6.0.1 với `--no-deps`, không nâng các thư viện ML. Các bước compile/shell syntax và `git diff --check` cũng được kiểm tra.
