# Hướng để B đóng góp thực sự — khảo sát 14/11/2026

## Kết luận khảo sát

Còn các hướng đáng kiểm tra, nhưng hiện chưa có bằng chứng bảo đảm một hướng sẽ làm A+B vượt A. Cần tìm thông tin Zero Trust giúp phân biệt các trường hợp HTTP/user–object tương tự nhau. Tăng số cột, đổi mô hình lớn hơn hoặc tăng số giờ của cùng một workflow không tự tạo ra thông tin này.

Đã đọc lại đề cương PDF gốc trang 5–7. BOLA là mục tiêu ML; BFLA và lateral movement chỉ kiểm tra chính sách; danh tính bị chiếm dụng nằm ngoài phạm vi ML. Vì vậy không dùng phát hiện thiết bị xấu/phiên bị đánh cắp hoặc request lateral bị chặn để thay cho kết quả phát hiện BOLA.

## Bằng chứng bổ sung từ development

Chạy `ml/research_b_signal.py` trên cùng split và cohort same-user của thí nghiệm tách nguồn; chỉ dùng dương train, không đọc bảng sau c0022. Đây là chẩn đoán sau khi đã xem development, không phải kiểm chứng độc lập hay chọn candidate mới.

| Thử nghiệm | PR-AUC | Recall tại ngưỡng calibration | FPR |
|---|---:|---:|---:|
| B đứng riêng | 0,3468 | 19,35% | 0,079% |
| Chỉ PDP deny | 0,0246 | 0% | 0% |
| Chỉ các đặc trưng graph gần đây | 0,1104 | 6,45% | 0,397% |
| Base rate | 0,0240 | — | — |

B có tính dự đoán khi đứng riêng; không thể kết luận B hoàn toàn vô dụng. Tuy nhiên, tính dự đoán riêng không đồng nghĩa có thông tin bổ sung sau A. Khi so sánh tại các ngưỡng đã khóa, B_core loại 1 false positive của A và không thêm false positive, nhưng không cứu positive A bỏ sót. B_context không thay đổi tập cảnh báo trong selection. Chỉ có 6 lượt tấn công độc lập ở selection, nên không gọi việc loại 1 false positive là cải thiện có ý nghĩa thống kê.

File số liệu: `results/ab-development-20261114/research-b-signal.json`.

## 1. Ưu tiên: quan hệ dịch vụ theo từng request và theo workflow

Hiện `Timeline` của `ml/ab_features.py` nối các cạnh OPA kế tiếp theo timestamp của cùng user. Đây là chuỗi thời gian sự kiện, chưa phải cây gọi nhân quả của một request: nhiều request đồng thời có thể xen nhau. Cần phân biệt điều này với lỗi rò rỉ tương lai; các kiểm thử nhân quả cửa sổ vẫn đạt.

Hướng mới:

1. Nhóm các cạnh SPIFFE nguồn–đích theo user + request ID đáng tin cậy, loại các ID xung đột. Không suy quan hệ cha–con chỉ từ thứ tự timestamp. Nếu cần cây gọi thật thì cần trace/span và kiểm tra propagation.
2. Với mỗi request, mô tả tập cạnh, đích, mẫu đường đi qua cloud, quyết định theo từng hop và độ phủ telemetry.
3. Tính độ bất ngờ của graph trong **cùng endpoint chuẩn hóa + method + workflow** bằng lịch sử trước thời điểm chấm điểm, thay vì gộp mọi hoạt động của user trong 5 phút.
4. Tổng hợp số/tỷ lệ request có graph hiếm và mức lệch khỏi workflow trong cửa sổ 5 phút. Giữ HTTP/object features tương ứng ở A.

Khả thi bước đầu: audit cache c0021 cho thấy 37.569 nhóm `(user, request ID)` có OPA; 2.267 nhóm có 2 cạnh SPIFFE khác nhau, 35.302 nhóm có 3 cạnh. Đây là số nhóm toàn khúc, chưa phải phân bố graph theo nhãn BOLA, chưa chứng minh mọi hop nội bộ có cùng ID hoặc ID do gateway tạo. Cần kiểm tra các điều này trước khi dùng làm feature.

Giả thuyết có thể thất bại: nếu đọc object của mình và của người khác đều có graph giống nhau trong cùng workflow, mô tả graph chính xác hơn vẫn không giúp phân biệt. Kiểm tra tỷ lệ graph của BOLA trùng graph hợp lệ trước khi xây model phức tạp.

Tài liệu: [OPA Envoy input/output và dynamic metadata](https://www.openpolicyagent.org/docs/envoy/primer), [W3C Trace Context](https://www.w3.org/TR/trace-context/). [UNICORN, NDSS 2020](https://www.ndss-symposium.org/ndss-paper/unicorn-runtime-provenance-based-detector-for-advanced-persistent-threats/) cho thấy hướng dùng ngữ cảnh và lịch sử provenance graph cho APT; không phải bằng chứng phương pháp này chắc chắn cải thiện BOLA/crAPI.

## 2. Ưu tiên song hành: workload truy cập object trong ngữ cảnh nào

Các số đếm hiện tại bỏ mất tương tác giữa danh tính workload, loại tài nguyên và workflow. Có thể thử lịch sử `(user, source SPIFFE, destination SPIFFE, object type)` và quan hệ workload–object, có điều kiện theo endpoint/method. Ví dụ: một object mới đối với user nhưng được xử lý qua workflow đã được ủy quyền khác với truy cập object mới qua một quan hệ dịch vụ bất thường.

Đây là giả thuyết thống kê, không phải quy tắc “object mới = BOLA”. Phải có hành vi hợp lệ truy cập object mới/nhiều object và các lần BOLA có graph bình thường. Raw UUID, user ID hoặc SPIFFE ID cụ thể không được trở thành cách nhớ tài khoản tấn công; dùng thống kê lịch sử, phép thử đổi tài khoản/workflow và ablation bỏ từng nhóm. Những tương tác chỉ dùng user–object–HTTP phải thuộc A mạnh, không đổi tên sang B để tạo đóng góp giả.

## 3. Thử cách kết hợp mô hình để giảm cảnh báo nhầm

B_core đã loại được 1 cảnh báo nhầm, nên có cơ sở để thử B làm tín hiệu hiệu chỉnh điểm A. Có thể so sánh ghép cột trực tiếp với bộ kết hợp nhỏ dùng điểm A và ngữ cảnh B. Dùng dự đoán out-of-time của A khi học bộ kết hợp, không dùng điểm A trên chính dữ liệu đã fit, và giữ nguyên baseline A tốt nhất.

Chọn cấu hình bằng development có buffer; khóa trước dữ liệu xác nhận mới. Đo đồng thời PR-AUC, recall tại FPR cố định và FPR tại ngưỡng đã khóa. Không chỉ bật cảnh báo khi cả A và B đều đồng ý: cách đó có thể làm mất recall slow-drip. Cũng không dùng “A+B không tệ hơn A do có lựa chọn bỏ B” làm bằng chứng B có đóng góp.

Đây là hướng rẻ để thử, nhưng không khắc phục được việc B không có thông tin bổ sung. Không sửa candidate hoặc ngưỡng đã khóa cho campaign hiện tại.

## 4. Ngữ cảnh quyền trên object: sát BOLA nhất nhưng mở rộng bài toán

SPIFFE nhận diện workload; nó không tự xác nhận user có quyền trên bản ghi. Policy hiện tại kiểm tra các điều kiện như service ACL, JWT, role, posture và step-up; chưa có phép kiểm tra ownership/sharing của từng object. Vì vậy BOLA có thể được PDP allow hoàn toàn bình thường.

Nếu có nguồn quan hệ quyền thật tại runtime, có thể bổ sung ngữ cảnh user–object–action: owner, được chia sẻ, được giao xử lý, quan hệ đã hết hạn. OPA hỗ trợ nạp dữ liệu ngoài, OpenFGA mô hình hóa quyền theo quan hệ. Đây là hướng có cơ chế trực tiếp nhất để phân biệt hai HTTP request giống nhau nhưng khác quyền trên object.

Tuy nhiên:

- Phải lấy quyền từ nguồn nghiệp vụ có thật tại thời điểm request; không lấy danh sách victim/nhãn từ attack runner làm feature.
- Lịch sử từng truy cập không đồng nghĩa quyền hợp lệ, và không thuộc sở hữu không đồng nghĩa bị cấm vì có thể được chia sẻ/ủy quyền.
- Thêm ngữ cảnh này là thí nghiệm mở rộng, không còn chỉ bộ B workload/PDP hiện tại. Không tự gọi đó là đã đạt phạm vi gốc.
- Nếu một rule quyền object phát hiện được hết, phải so sánh với rule đó. Khi đó có thể chứng minh giá trị kiểm soát quyền mà chưa chứng minh giá trị bổ sung của ML so với baseline.
- Không thay policy/cách chặn giữa các campaign đã khóa. Một bộ quan sát quyền trong shadow phải có protocol, đo overhead và dữ liệu xác nhận riêng.

Nguồn: [OWASP BOLA — kiểm tra quyền trên từng record](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/), [OPA External Data](https://www.openpolicyagent.org/docs/external-data), [OpenFGA Direct Access](https://openfga.dev/docs/modeling/direct-access). Đây là đề xuất suy ra từ các cơ chế đó; các nguồn không chứng minh A+B sẽ thắng trong đồ án này.

## Dữ liệu cần để thử các hướng trên

Thêm workflow BOLA mechanic-report qua query parameter bên cạnh vehicle-location; đồng thời thêm hành vi hợp lệ chạm nhiều object được phép, hoạt động quản lý/bảo trì và object mới được tạo/chia sẻ. Xác minh quyền và kết quả truy cập bằng dữ liệu nghiệp vụ, gán nhãn offline. Giữ cả burst và slow-drip, cùng user/workload có cả âm và dương; không gắn cloud, posture xấu hoặc service lạ chỉ cho mẫu tấn công.

Thêm workflow tự nó không bảo đảm B hữu ích. Mục đích là kiểm tra trong điều kiện thực tế: khi số request và object tương tự, ngữ cảnh workload/quyền có giúp không? Phải giữ và báo cả các BOLA dùng graph/thiết bị/phiên hoàn toàn bình thường. Prototype mechanic-report hiện có marker attack và đi cổng khác; không dùng nguyên bản để thu dữ liệu ML.

Không ưu tiên thiết bị xấu, MFA thấp, session hijack hoặc lateral movement để tạo chênh lệch trong kết quả BOLA: đề cương phân biệt rõ phạm vi này. Role/ACR đọc được từ JWT HTTP cũng không mặc nhiên là thông tin độc quyền của B; phần giá trị Zero Trust là xác minh nguồn và thực thi chính sách, cần định nghĩa phép so sánh rõ ràng.

## Kế hoạch thử có điểm dừng

1. Audit graph per-request trên development: độ phủ/ID xung đột, graph trùng giữa âm–dương trong cùng workflow, phần lỗi của A có B khác biệt hay không. Nếu graph không phân biệt thì không đầu tư GNN/Transformer.
2. Thử feature tương tác và bộ hiệu chỉnh nhỏ bằng các split thời gian của development; giữ A cơ sở và A object-context mạnh làm comparator, công bố toàn bộ trial.
3. Chuẩn bị campaign đa workflow + âm khó, đóng băng protocol/nguồn nhãn trước khi thu, đánh giá dữ liệu mới. Không đổi manifest hoặc nhiệm vụ xác nhận hiện tại.
4. Chỉ kết luận đóng góp khi CI95 chênh lệch PR-AUC dương so với A/baseline, giữ recall/FPR và recall biến thể mới. Tăng số lượt độc lập giúp thu hẹp CI; không cứu được hiệu ứng thực sự bằng 0.

Nếu các hướng trong phạm vi gốc vẫn không có đóng góp, kết luận đúng là ngữ cảnh workload/PDP hiện có chưa cải thiện phát hiện BOLA ở môi trường này. Trao đổi với GVHD về ngữ cảnh quyền object hoặc cách trình bày kết quả âm theo điều khoản rà soát tiêu chí; không tự đổi mục tiêu nghiệm thu.
