# Đối chiếu trực tiếp đề cương và mã — 15/11/2026

Nguồn chính: `~/DeCuongChiTiet_KLTN_ZTA.pdf`, đọc lại trang3–7 trong phiên này. Kết luận: có lỗi hiện thực hóa phép đo ở legacy và thiếu đối chứng quan trọng trong dữ liệu; chưa có cơ sở kết luận toàn bộ log thô hỏng hoặc code là nguyên nhân duy nhất B chưa cải thiện.

## Đề cương thực sự quy định gì

Mục6, Bước2, trang5–6:

> “nhóm A là đặc trưng HTTP thông thường, gồm cả đặc trưng gắn người dùng với mã đối tượng được truy cập”

Ví dụ A được nêu là số mã đối tượng khác nhau và mã chưa từng thuộc tập truy cập của người dùng. PDF không khóa đúng14 cột, cũng không cho phép loại user–object để làm A yếu. Không định nghĩa ownership oracle là một feature A.

> “nhóm B là đặc trưng chỉ có trong môi trường Zero Trust”

Các ví dụ cụ thể: số danh tính đích, cặp gọi chưa từng thấy, tỷ lệ PDP từ chối; tỷ lệ lời gọi cross-cloud và cặp cross-cloud mới từ SPIFFE ID.

Cùng bước quy định cửa sổ5 phút, bước1 phút, entity là user hoặc workload; dương khi chứa ít nhất một lời gọi phát sinh từ một lượt tấn công. Mục6 Bước3 yêu cầu nền có hành vi khác thường định trước, BOLA crAPI và biến thể thủ công riêng test. Bước4 yêu cầu XGBoost, baseline threshold/A/A+B, split thời gian có buffer và kiểm shortcut learning. Mục7 yêu cầu quy mô100 lượt độc lập/150 giờ nền và các ngưỡng recall/FPR/CI/holdout; có rà soát sau shadow.

## Kết quả audit theo loại vấn đề

| Yêu cầu | Hiện thực hóa đã kiểm | Phán định |
|---|---|---|
| A biểu diễn thống kê HTTP, tách đóng góp B | Legacy `features_v2.window_features` nhận hỗn hợp Envoy/OPA/BFF, tính status/read-write/gaps/path trên tập đó | **Lỗi phép ablation:** thêm log non-HTTP làm thay A dù HTTP giữ nguyên; không đại diện HTTP thuần nhất quán |
| B có tỷ lệ PDP từ chối | Legacy `denies` nhận decision=False **hoặc** HTTP401/403 ở mọi stream, chia tổng events | **Lỗi định nghĩa/mẫu số:** không phải count/rate OPA decision; có thể đếm nhiều lần một sự kiện |
| A có user–object | Legacy bỏ post ID dạng chuỗi mờ; comment viện dẫn điểm tăng khi bỏ | **Phạm vi feature chưa được khai báo/kiểm soát:** PDF không nói chỉ UUID/số hoặc bỏ public. Không khẳng định mọi lựa chọn private-only đều sai; phải định nghĩa theo tài nguyên/quyền có căn cứ, giữ đối chứng và không chọn theo kết quả test |
| Kiểm shortcut learning | 21 khúc development: pool attack có772 location attack,0 location benign; nhóm khác có5381 location benign | **Thiếu đối chứng thiết kế:** same-user có benign tổng quát vẫn chưa loại shortcut workflow/private-object. PDF không ghi nguyên văn phải cùng account/cùng endpoint; đây là đối chứng cần thiết để thực hiện mục kiểm shortcut có sức thuyết phục |
| Cặp gọi chưa từng thấy | Legacy global history; nhánh tách nguồn per-entity history | **PDF chưa quy định rõ phạm vi:** global/per-entity, lookback, warmup phải khai báo trước. Zero không tự chứng minh bug |
| B gốc làm phép so chuẩn | Một protocol chọn object–workload interaction làm primary | **Mở rộng thí nghiệm:** không đồng nghĩa B gốc; cần báo riêng, giữ ablation B gốc |
| Cùng entity/population cho A/B | Nhánh tách nguồn dùng resolver OPA/BFF chung để gán user cho Envoy | **Dependency đã công bố, không tự là lỗi:** A lấy giá trị HTTP nhưng attribution dựa thêm OPA. H1 incremental features khác H2 giá trị tổng thể của Zero Trust |
| Dương theo request của run | Matcher exact entity/time/target UUID;161 BOLA lịch sử đều có victims_used | **Chưa thấy lỗi fallback thiếu target ở tập đã kiểm.** Không đánh đồng failed attempt với successful exploit; phải công bố cohort/metric. Định nghĩa PDF bao gồm lời gọi phát sinh từ run, không tự đòi mọi lời gọi đều thành công |
| Window5 phút/step1 phút | Pipeline dùng300/60 giây | **Đúng về độ rộng/bước**, không tự chứng minh source/labels bên trong đúng |

## Tái hiện lỗi code độc lập với điểm mô hình

Script `results/proposal-code-audit-20261115/counterexamples.py`, output `counterexamples.json`. Đây là ví dụ synthetic nhỏ để kiểm ngữ nghĩa hàm, không phải thí nghiệm hiệu quả ML.

Cùng hai request HTTP (một403, một200), chỉ thêm bản ghi OPA/BFF của request bị từ chối:

| Chỉ số A legacy | HTTP giữ nguyên | Sau thêm OPA/BFF |
|---|---:|---:|
| pct_4xx |0,5|0,6667|
| read/write statistic |2|4|
| gap_mean |10 giây|3,3333 giây|

Một PDP decision deny bị legacy tính deny_count=3 và deny_rate=0,75, trong khi nhánh tách nguồn tính đúng1 decision/1 decision có kết quả=1,0. Cùng post ID chuỗi mờ, parser legacy cho0 object, parser version mới cho1.

Điều này chứng minh có lỗi phép đo cụ thể, không cần suy từ PR-AUC tốt/xấu. Nó không chứng minh mọi feature, mọi nhãn hay toàn bộ raw logs đều sai.

## Trạng thái các nhánh — tránh gọi tất cả đều chưa sửa

- `ml/features_v2.py`: legacy giữ nguyên để tái lập các kết quả cũ; các vấn đề nêu trên còn trong hiện thực hóa cũ.
- `ml/ab_features.py`: **đã tách A từ Envoy, B decision từ OPA từ trước phiên sửa gần đây**. Không quy các kết quả B_core của nhánh này cho lỗi deny trộn HTTP ở legacy.
- `ml/matched_features_v2.py` dùng cho pilot v3: parser object đã tính opaque posts, labels theo request ledger và trace/permission verification. Vẫn cần qua pilot live, không chỉ unit tests.
- `ml/research_http_object_fix_v3.py`: diagnostic tính lại object HTTP trên lịch sử, giữ B/nhãn/params/split; A base+B tăng điểm nhưng CI chạm0 và không vượt HTTP object-history control. Không phải xác nhận độc lập.
- Pilot v3 mới đang chờ riêng; không trộn với đợt đã khóa. Không sửa source/model/policy/traffic trong phiên đối chiếu này.

## Cách làm tốt nhất theo đúng bản đề cương trước khi sửa giả thuyết

1. **Chốt data contract từng cột**: ý nghĩa, đơn vị (request/hop/decision), source, dedup key, mẫu số và timestamp; phân biệt UNKNOWN với0. Số dòng log không phải số request.
2. **Chốt A/B gốc trước**: A giữ đầy đủ HTTP/user–object; B original families, đúng OPA decision và SPIFFE. B_workflow/B_object là secondary được khai báo riêng.
3. **Audit ground truth**: request thật→actor→object/action→phản hồi; exact request ID; đối chiếu source principals ở từng hop và decision. Giữ attempt và successful-BOLA cohort rõ tên; không dùng ground truth làm feature.
4. **Sửa nền/thực nghiệm**: chính actor attack có cả đọc object được phép trên cùng chức năng, first-observed object hợp lệ, known object, nhanh/chậm; matched budgets và normal/background khác thường. Không tạo workload path chỉ dành riêng attack.
5. **Kiểm lịch sử/cửa sổ**: half-open interval, novelty trước đầu cửa sổ, không dùng bằng chứng tương lai; global/per-user novelty có protocol rõ. Window chứa request attack gán đúng định nghĩa; dữ liệu không xác minh không tự thành benign.
6. **Gate trước thu dài**: trace/identity coverage theo cả hai arm, đủ matched pairs, B có biến thiên được hiểu; pilot là development. Không lấy100 lượt hoặc150 giờ để thay kiểm chất lượng.
7. **Đánh giá độc lập**: XGBoost cố định, baseline threshold, A base và A HTTP mạnh, B gốc; calibration-only threshold, temporal buffers, holdout variants, bootstrap theo lượt/cặp và block phụ thuộc. Không nâng B mở rộng thành primary sau khi nhìn xác nhận.
8. **Chỉ sau đó kết luận giả thuyết**: có lỗi legacy không có nghĩa sửa xong B chắc thắng. Nhánh đã tách nguồn vẫn cần dữ liệu đối chứng mới; nếu không có cải thiện, trình bằng chứng để rà soát tiêu chí theo mục7.

Tôi khuyên **chưa đổi đề cương sang authority/ownership detector làm chính** trước các bước trên. Làm vậy ngay sẽ làm lẫn việc sửa phép đo với việc thay bài toán/nguồn thông tin.

## Nghiên cứu hỗ trợ và giới hạn suy luận

- OWASP API1:2023: cùng endpoint/function được phép vẫn có thể vi phạm quyền object. Điều này giải thích tại sao normal traffic cần đối chứng cùng chức năng và xác minh object/action.
  https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/
- Arp et al., USENIX Security2022: thiên lệch dữ liệu, lựa chọn/đánh giá và tương quan giả có thể làm lệch kết luận ML. Đó là căn cứ để sửa design/source trước khi đánh giá giá trị feature.
  https://www.usenix.org/conference/usenixsecurity22/presentation/arp
- OPA External Data: rule cố định vẫn có thể dùng dữ liệu owner/permission để kiểm quyền. PDF mô tả “chính sách tĩnh không hiểu ngữ cảnh” cần diễn đạt hẹp thành “chính sách service-level đang triển khai chưa bao phủ quyền object”; đây là chỉnh độ chính xác lý luận, không chứng minh mọi mục tiêu đề cương sai.
  https://www.openpolicyagent.org/docs/external-data

## Bằng chứng đi kèm

- Đề cương PDF gốc, trang3–7.
- `results/proposal-code-audit-20261115/counterexamples.json`: tái hiện source/mẫu số/object parser.
- `results/collection-design-audit-20261115/all-development-result.json`: audit21 khúc lịch sử, không đọc xác nhận mới.
- `results/collection-design-audit-20261115/object-window-distribution.json`: phân bố object theo nhãn và split.
- `results/proposal-directions-20261115/identity-dependency.json`: attribution dùng OPA trên một khúc, giới hạn phạm vi được ghi rõ.
- `results/http-object-fix-v3-20261115/result.json`: diagnostic sửa object definition, không phải đánh giá xác nhận.
