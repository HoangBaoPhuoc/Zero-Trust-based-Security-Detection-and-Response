# Hệ thống khác xử lý quyền-object như thế nào?

Research ngày 16/11/2026; nguồn sơ cấp đã kiểm trực tuyến. Kết luận áp dụng
repo là suy luận kỹ thuật, chưa triển khai hoặc đo hiệu quả mới.

## 1. Mẫu kiến trúc chung

Các hệ thống được khảo sát đưa user, action và resource cụ thể vào quyết định
quyền. Chứng chỉ workload và role là đầu vào bổ sung, không thay thế quan hệ
quyền trên object. Kiểm quyền có thể nằm trong ứng dụng hoặc được ủy thác cho
PDP riêng; không bắt buộc phải thêm một sản phẩm mới.

| Hệ thống/nguồn | Cách xử lý | Điều cần học cho repo |
|---|---|---|
| [Google Zanzibar, ATC 2019](https://research.google/pubs/zanzibar-googles-consistent-global-authorization-system/) ([paper](https://storage.googleapis.com/gweb-research2023-media/pubtools/5068.pdf)) | Lưu/đánh giá ACL với mô hình quan hệ và tính nhất quán theo thứ tự nhân quả | Quyền-object là dữ liệu cần quản lý, gồm thay đổi quyền và nội dung; không suy quyền từ graph workload |
| [OpenFGA Direct Access](https://openfga.dev/docs/modeling/direct-access) | Authorization model mô tả quan hệ, tuples user–relation–object mô tả các sự thật, application gọi Check | Phải có nguồn cập nhật quan hệ thật; cài engine không tự tìm ra ownership |
| [Cedar](https://docs.cedarpolicy.com/overview/terminology.html) | Application gửi principal, action, resource, context và entity data cho engine trả allow/deny | Chỉ gửi role và path prefix là thiếu đầu vào cho kiểm quyền từng xe |
| [OPA External Data](https://www.openpolicyagent.org/docs/external-data) | Có thể nhận metadata resource trong input hoặc đồng bộ/pull dữ liệu ngoài; OPA không mặc định là nguồn sự thật | Có thể tận dụng OPA hiện có; cần adapter quyền và đánh đổi freshness/latency |
| [OWASP IDOR Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html) | Kiểm quyền từng object; ví dụ truy vấn chỉ trong tập object user được phép thay vì toàn bảng | Sửa BOLA có thể thực hiện ngay tầng service, không phụ thuộc ML |
| [Istio Security](https://istio.io/latest/docs/concepts/security/) | Xác thực peer/request, policy theo context; CUSTOM ủy thác external authorizer | Service mesh cung cấp nơi thực thi; không tự có quan hệ user–xe trong DB |

Không coi cả sáu nguồn là benchmark A+B so với A. Đây là kiến trúc authorization,
không phải bằng chứng đóng góp ML cho BOLA của crAPI.

## 2. Dữ liệu quyền phải đúng và đủ mới có quyết định đúng

[OpenFGA source of truth](https://openfga.dev/docs/best-practices/source-of-truth)
phân biệt dữ liệu ứng dụng và dữ liệu quyền. Có thể quản lý một phần quyền ở
engine, còn hierarchy/profile vẫn ở hệ thống ứng dụng/IdP. Repo cần khai báo
nguồn của quan hệ user–vehicle/report, không nạp fixture của attack runner.

[OpenFGA consistency](https://openfga.dev/docs/interacting/consistency) mô tả
trade-off cache/freshness: khi cache được bật, Check có thể chưa thấy tuple vừa
đổi. Đây là lý do phải kiểm thu hồi, version và thời điểm bằng chứng khả dụng;
không chỉ kiểm một cặp owner/nonowner tĩnh. Không đồng nhất mode consistency
của OpenFGA với toàn bộ đảm bảo của Zanzibar.

Ứng dụng phải xác thực end user rồi ánh xạ ổn định sang subject nghiệp vụ;
caller không được tự khai owner. Nếu dùng relation store, authority phải đủ
cho tất cả quyền có thể áp dụng, gồm share/delegate/admin nếu ứng dụng hỗ trợ.
Không tìm thấy grant trong một bộ quan sát chưa đầy đủ là UNKNOWN, không phải
DENY có thẩm quyền. Khi thiếu context, đường enforcement cần chính sách lỗi rõ
ràng; đường phân tích phải giữ lý do thiếu dữ liệu riêng.

## 3. Đối chiếu code repo: phần còn thiếu là kiểm quyền-object

`opa/crapi-policies/zta_crapi.rego` có JWT/role, posture/trust/step-up và service
ACL. `crosscloud_crapi.rego` kiểm quyền workload/path. Đọc source chưa thấy
phép tra user có quyền read_location trên vehicle_id đang được yêu cầu.
Bởi vậy own/foreign location có thể cùng allow trong đúng thiết kế hiện tại.
Đây là khoảng trống kiểm quyền-object so với các kiến trúc khảo sát; chưa gọi
là cấu hình sai nếu mục đích thí nghiệm là giữ lỗ hổng crAPI để ML phát hiện.

**Đính chính nhận định mechanic report trước đây:**
`services/bff/main.py::_rbac_ok` cho GET/HEAD/OPTIONS qua trước nhánh kiểm
`_MECHANIC_PREFIXES`. Trong Rego, `role_read_ok` cũng cho phép các role đọc
chung; `mechanic_only_path` chỉ được dùng trong các nhánh write ở phần đã đọc.
Do đó tên prefix KHÔNG chứng minh GET mechanic_report bị role gate chặn.
Protocol v3 và vài ghi chú cũ khẳng định chặn role mạnh hơn bằng chứng source.
Chưa phát traffic live trong lượt research này, nên vẫn phải kiểm toàn bộ
routing/policy runtime trước khi nói owner GET thành công hay BOLA khả thi.
Giữ nguyên tài liệu/source freeze cũ, không sửa checksum để che khác biệt.

## 4. Phương án hợp lý với hạ tầng hiện có

Không cần chọn ngay Zanzibar/OpenFGA/Cedar làm dependency. Đề xuất đầu tiên là
một proof-of-concept OPA riêng trong lab, dùng dữ liệu quyền từ backend thật:

1. Xác định semantics từng action: read_location, read_report; scope owner,
   mechanic/admin/share nếu thực sự tồn tại. Kiểm nguồn dữ liệu bằng source và
   quan hệ DB/API đã xác thực. Định nghĩa identity mapping Keycloak→crAPI.
2. Adapter chỉ đọc lấy resource ID từ request và metadata quyền từ authority.
   Request vào evaluator gồm subject, action, resource và policy/data version;
   source workload giữ như một điều kiện độc lập. Không chấp nhận owner do
   client tự gửi, không đổi nhãn benign/attack để phù hợp rule.
3. Thử riêng endpoint/môi trường kiểm chứng chính sách: own allowed, foreign
   denied, unknown/nonexistent, hết hạn/thu hồi nếu hệ thống hỗ trợ. Kiểm deny
   không bị một nhánh allow khác bỏ qua. Với Rego nhiều rule cùng head allow,
   thêm một allow object-check riêng không biến nó thành điều kiện bắt buộc.
4. Đo hiệu quả policy/rule và overhead riêng. Không thay policy giữa đợt thu
   frozen hoặc nhập dữ liệu hai cấu hình thành một thiết kế.

Đối với đánh giá detection có thể xây evaluator object-level shadow tách rời
policy đang thực thi. Đây là đề xuất thí nghiệm, không phải kiến trúc sản xuất:
không tắt gate hiện có, không khẳng định shadow_deny là enforced PDP deny.
Nguồn shadow và thời điểm quyết định phải được ghi riêng; feature mới phải có
schema/protocol mới, không thay nghĩa cột deny cũ một cách âm thầm.

## 5. Vì sao cách làm này vẫn chưa bảo đảm đạt A+B>A?

**Enforce:** BOLA bị chặn; HTTP A cũng nhìn thấy 403 hoặc kết quả từ chối tương
ứng. A+B chưa chắc hơn A. Đây là thành công của kiểm quyền, không tự là gain ML.

**Shadow:** object evaluator có thể nhận ra vi phạm trong khi ứng dụng lab vẫn
trả 200. Tín hiệu này có khả năng bổ sung ngoài HTTP access logs, nhưng nguyên
nhân là dữ liệu quyền và phép kiểm mới. Phải so A+B với chính rule shadow và
với A cộng cùng context khi context cũng lấy được qua HTTP. Nếu rule hoàn hảo,
không thể đòi ML vượt nó về PR-AUC; không cố tình làm rule yếu để tạo gain.

**Giữ nguyên B_CORE/policy hiện tại:** không có sửa cấu hình vô hại nào bảo đảm
B thay đổi đúng với quyền-object. Cần tìm biến thiên tự nhiên có giá trị ngoài
HTTP trên development, hoặc báo giới hạn. Nền đa dạng chỉ tạo cơ hội kiểm
định, không bảo đảm thông tin mới.

Với đề cương: mục tiêu ML là BOLA, XGBoost và so baseline/A/A+B. Thêm object
policy có thể vẫn thuộc thiết kế Zero Trust về kiến trúc, nhưng thay policy,
nguồn quyền hoặc nghĩa quyết định là thay thiết kế thí nghiệm cần công bố và
khóa lại. Shadow deny không tự tương đương tỷ lệ PDP thực sự từ chối trong
định nghĩa B cũ. Cần chốt phạm vi đó trước dữ liệu xác nhận; không tuyên bố đã
đạt đề cương chỉ vì hệ thống khác dùng fine-grained authorization.

## 6. Khuyến nghị cụ thể

Làm rõ hợp đồng quyền-object và kiểm chứng nó bằng OPA trong môi trường riêng
là bước có cơ sở nhất để chứng minh Zero Trust chống BOLA. Song song, giữ phép
so B_CORE hiện tại để trả lời đúng giả thuyết ML gốc. Nếu muốn object-level
PDP thành nguồn B chính, chuẩn bị protocol/baseline mới và đối chiếu GVHD trước
campaign. Chưa thay deployment hoặc khởi động thu mới trong lượt này.
