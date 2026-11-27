# Audit các chỗ sai trong triển khai và thu dữ liệu — 15/11/2026

## Kết luận

Đã xác nhận lỗi tính feature ở pipeline legacy, thiếu đối chứng traffic, thiếu gate bắt thiếu đối chứng và phạm vi object chưa được kiểm soát. Những vấn đề này ảnh hưởng độ tin cậy của phép so A/B. Chưa xác lập được tỷ lệ đóng góp nhân quả của từng lỗi vào các điểm mô hình; không kết luận toàn bộ raw logs sai hoặc sửa xong B chắc thắng.

Đây là phát hiện ở mã và artifact, không đủ lịch sử để quy mọi phần cho một người viết. Bản tách nguồn đã sửa một số lỗi từ trước; phải phân biệt version.

## 1. Thiếu đối chứng cùng chức năng trên chính actor — ưu tiên cao nhất

**Mã:** `tests/crapi_load_n1.sh:156`, `:166`, `:249`, `:253`, `:259`.

Pool testuser01/testuser02/merchant01 được chọn cho cả phiên benign và attack. Tuy nhiên khi own-list không có xe, get_own_vehicle trả chuỗi rỗng; N1 tiếp tục, và điều kiện own_uuid khác rỗng mới gọi location. Kết quả là benign chung có, nhưng benign location của actor không có.

**Đã đo:** 21 khúc development: 772 location request nhãn attack từ pool này, 0 location benign; nhóm user khác có5381 location benign. Đây là số request, không phải772 lượt độc lập. Phân loại dùng matcher hiện tại và chưa thay kiểm quyền độc lập.

**Tác động có thể có:** mô hình phân biệt workflow/loại object/nhóm tài khoản thay vì quyền truy cập. Same-user không đủ khử shortcut nếu hai lớp vẫn làm hai loại hành vi khác nhau.

**Sửa đúng:** actor phải có object riêng được xác minh; cả own/foreign read trên cùng chức năng, số object/request và nhịp được đối chứng. Xác minh response, không chỉ HTTP200. Cần thu mới; không thể tạo normal request chưa từng xảy ra bằng sửa CSV.

## 2. Gate chất lượng bỏ sót lỗi trên — ưu tiên cao

**Mã:** `scripts/run_bola_confirmation2.sh:59`–`:67`; nền chỉ kiểm own_uuid rồi bỏ nhánh nếu rỗng.

Gate kiểm status valid, số request và tỷ lệ HTTP không200, rồi log streams khác0. Một account không có xe vẫn trả vehicles HTTP200; vì location request chưa được phát ra nên không làm tăng error rate. Gate có thể báo QUALITY_AND_EXPORT_OK mà thiết kế đối chứng thiếu.

**Sửa đúng:** ngoài sức khỏe vận hành, kiểm coverage actor×workflow×class và quyền thật; cùng actor có đủ hai arm hợp lệ/attack, đủ object budgets và số lượt độc lập. Log chảy không thay thế tính đầy đủ của phép thử. Gate v3 đã chuẩn bị phần kiểm matched episodes, nhưng còn chờ kiểm chứng live.

## 3. A legacy bị ảnh hưởng bởi log ngoài HTTP — lỗi code đã tái hiện

**Mã:** `ml/features_v2.py:313`, `:320`–`:328`, `:427`.

build_chunk gom Envoy/OPA/BFF rồi window_features tính status, method, path và khoảng cách thời gian trên hỗn hợp đó. A vì vậy có thể thay đổi theo số bản ghi authz/audit của cùng request.

**Counterexample:** giữ nguyên hai request HTTP, thêm OPA/BFF của cùng request403: pct_4xx từ0,5 thành0,6667; gap_mean từ10 thành3,3333 giây. Đây là ví dụ synthetic chứng minh ngữ nghĩa code, không là đo mô hình.

**Sửa đúng:** A tính trên HTTP canonical với quy tắc dedup định trước; resolver entity dùng chung phải công bố riêng. `ml/ab_features.py:196` đã tách nguồn này từ trước. Không quy kết quả của nhánh đó cho bug source legacy.

**Khôi phục:** có thể trích lại từ raw logs/canonical caches còn path, request ID, user mapping và timestamp; phải lưu output/model phiên bản mới, không ghi đè kết quả cũ.

## 4. B legacy tính sai PDP deny — lỗi code đã tái hiện

**Mã:** `ml/features_v2.py:339`, `:356`.

Denies nhận decision=False hoặc code401/403 trên nhiều stream; mẫu số tổng events không phải tổng quyết định PDP có kết quả. HTTP403 có thể từ BFF/app; nhiều bản ghi có thể mô tả cùng một deny.

**Counterexample:** một PDP deny xuất hiện ở HTTP/OPA/BFF bị tính deny_count=3; nhánh tách nguồn ghi đúng1 PDP deny. Legacy rate0,75 trong ví dụ, OPA rate1/1=1,0.

**Sửa đúng:** numerator chỉ OPA explicit false, denominator chỉ OPA decisions có boolean kết quả; giữ từng policy hop theo contract, dedup cùng request/hop. Không có decision thì UNKNOWN/NaN. Nhánh `ml/ab_features.py:203`–`:214` đã thực hiện riêng từ trước.

## 5. Quy tắc object loại nhiều benign traffic — scope và thiên lệch cần sửa

**Mã:** `ml/features_v2.py:88`–`:96`.

UUID/số được đếm, opaque post ID bị bỏ. Comment viện dẫn AUC tăng khi bỏ public posts. Không suy private/public hay quyền sở hữu chỉ từ hình dạng ID. Đề cương mô tả user–object nhưng không khóa chính xác loại ID/private-only; cần ghi rõ mọi quyết định scope và kiểm bằng control.

**Đã đo:** pool actor có44.831 benign post-detail requests bị loại khỏi object count. Selection same-user:31/31 dương có object,1143/1261 âm không có object;118 âm còn lại có object (âm còn gồm benign_noise).

**Tác động có thể có:** A giải phần lớn bài toán bằng việc object được parser đếm có xuất hiện hay không. Đây không tự chứng minh mọi lựa chọn feature theo loại tài nguyên đều sai, nhưng lựa chọn theo điểm đã xem không thể tiếp tục coi là test độc lập.

**Sửa đúng:** trích object IDs theo loại tài nguyên và contract thống nhất; giữ public objects khi đo all-object statistics; nếu muốn private-only phải có nguồn/định nghĩa riêng và ablation công bố trước. Parser version mới đã khôi phục opaque IDs. Cần dữ liệu đối chứng private-object thật bên cạnh việc sửa parser.

## 6. Lẫn phạm vi B và tính toàn vẹn thí nghiệm — lỗi diễn giải/quy trình

- `scripts/run_bola_confirmation2.sh:76` đặt B_workload_object là primary của một protocol mở rộng. Nó không tự tương đương các B gốc ghi trong PDF. Báo riêng, không đổi tên sau khi nhìn kết quả.
- Manifest A/B cũ đã lệch hash ở `tests/candidate_confirmation_workload.sh` trước phiên audit. Evaluator từ chối là đúng; không thay hash để che thay đổi. Manifest nhánh B-directions vẫn khớp lúc kiểm trước.
- QUality/collection hoàn thành không đồng nghĩa model acceptance hoàn thành: runner có thể ghi AB_EVAL_FAILED rồi tiếp tục nhánh khác. Cần báo trạng thái từng thí nghiệm.

## Những điểm chưa được chứng minh là bug

1. Cặp workload mới bằng0: có thể là hệ quả lịch sử đã gặp hết topology, không tự là sai parser. Global/per-entity lookback phải khai báo; PDF chưa chốt.
2. A dùng OPA/BFF để attribution: dependency đã công bố trong nhánh tách nguồn. Không tự là label leakage; cần phân biệt giá trị cột HTTP với giá trị toàn pipeline định danh. Gateway HTTP vẫn có thể được cấu hình log user/request độc lập.
3. Mọi nhãn sai: chưa có bằng chứng. 161 lượt BOLA lịch sử đã kiểm có victims_used. Chưa thay audit ownership/response cho từng request.
4. B không hữu ích: chưa chứng minh. Sửa public IDs làm base A+B tăng điểm, nhưng CI chạm0; không vượt object-history control trên tập development nhỏ.
5. Tất cả raw logs hỏng: chưa có bằng chứng. Việc dựng lại cùng bảng chỉ xác nhận tái lập, không chứng minh thiết kế đúng; ngược lại lỗi bảng không tự làm raw logs vô dụng.

## Thứ tự khắc phục

1. Giữ raw logs/version cũ làm bằng chứng và diagnostic, tránh coi là xác nhận cho design sửa.
2. Chốt feature contract A/B original, source/unit/dedup/history/unknown; tái trích dữ liệu đủ điều kiện và đánh giá lại cùng split/params.
3. Thu pilot matched mới, bắt buộc qua gate actor/workflow/rights/trace; sửa traffic thiếu đối chứng trước campaign dài.
4. Giữ A mạnh và original B, báo B mở rộng riêng; khóa model/ngưỡng trước xác nhận mới.
5. Chỉ dùng phép xác nhận độc lập để kết luận đóng góp, không suy mọi nguyên nhân từ điểm train/test của dữ liệu đã xem.

## Bằng chứng và nghiên cứu

- `results/collection-design-audit-20261115/all-development-result.json`:21 caches, đã kiểm lại SHA256 không đổi trong phiên này.
- `results/proposal-code-audit-20261115/counterexamples.json`: code semantics; hashes nguồn đã kiểm lại.
- `results/proposal-directions-20261115/identity-dependency.json`: một khúc attribution; hashes đã kiểm lại, không phải đối chứng no-Zero-Trust toàn hệ thống.
- `results/proposal-ab-repair-20261115/freeze-audit.json`: snapshot lệch/khớp manifest, không tự khẳng định trạng thái vĩnh viễn.
- Đề cương gốc trang5–7, đọc lại ở phiên trước và mã đối chiếu trực tiếp phiên này.
- OWASP API1:2023: BOLA dùng endpoint được phép, sai ở quyền object; cần đối chứng/ground truth đúng tầng: https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/
- Arp et al., USENIX Security2022: bias/evaluation pitfalls trong ML security: https://www.usenix.org/conference/usenixsecurity22/presentation/arp

Phiên này chỉ audit và ghi báo cáo. Không đổi nguồn đã khóa, policy, model hay traffic đang chạy.
