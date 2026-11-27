# Có thể lấy code đi thu dữ liệu theo đề cương chưa?

## Kết luận

**Có thể dùng bản verified mới để chạy pilot kiểm chứng, sau preflight và sau
khi benchmark cũ kết thúc. Chưa dùng nó như collector bộ dữ liệu chính 150 giờ.**
Pilot chưa chạy thật trên toàn bộ chuỗi mới; kết luận hiện tại dựa trên source,
93 test, snapshot runtime và phép thử export Loki thật có phạm vi nhỏ.

Lệnh mặc định mới: `bash scripts/run_verified_bola.sh`. Không khởi chạy bản
thứ hai khi tmux `bola-collection-corrected` đang chờ. Collector chỉ tạo pilot,
không tự train, deploy hoặc chạy chiến dịch dài.

## Đối chiếu đề cương PDF trang 5–7

| Yêu cầu | Hiện trạng | Quyết định |
|---|---|---|
| Target ML là BOLA; BFLA/lateral là test policy | Trainer mới chặn positive ngoài BOLA | Phù hợp phạm vi code |
| HTTP A có user–object history; B là workload/PDP/cross-cloud | Có source-separated schema, A_strong là comparator bổ sung | Phù hợp định nghĩa; chưa chứng minh gain |
| Window 300s, step 60s | Có builder và validator | Đã kiểm bằng fixture |
| Positive khi có request từ attack run | Pilot chỉ chấp nhận BOLA thành công, dừng khi outcome sai/không rõ | Hợp lý để kiểm feasibility; collector chính cần tách attack-origin khỏi exploit-outcome để tuân định nghĩa đề cương |
| Nền hợp lệ và nền khó | Pilot có warmup dashboard/public post, own/foreign đối chứng; measurement có washout | Chưa có collector nền hỗn hợp dài đã nghiệm thu |
| >=100 lượt độc lập, >=150h nền hợp lệ | 24 episode, trong đó 12 BOLA; 4 actor, một workflow | Chưa đạt; không nhân số window thành số lượt độc lập |
| History đủ cho A_strong 2h | Pilot warmup 30 phút; trainer đòi >=2h | Pilot không tự đáp ứng training A_strong ở các episode đầu |
| Temporal split/buffer, held-out variants | Code có guard; protocol mẫu còn là path ví dụ | Chưa có collection/split plan đầy đủ gắn với dữ liệu mới |
| Freeze policy trước sinh dữ liệu | Bản verified kiểm policy ConfigMap khớp source và snapshot image/config trước–sau | Guard mới có; chưa thay bằng chứng mTLS/PDP coverage toàn hệ |
| Baseline/A/A+B, CI/negative controls/SHAP | Có trainer/evaluator mới và regression | Chưa train trên dataset live schema mới |
| Shadow/overhead | Batch scorer có, arrival-time vẫn chưa xác minh | Chưa đủ nghiệm thu vận hành; không phải điều kiện phải có đủ trước pilot |

Không gọi toàn bộ các phần chưa hoàn thành là bug. Nhiều phần là thiết kế/kiểm
chứng của campaign chính chưa được triển khai. Chỉ tăng duration của pilot
không giải quyết các khác biệt trên.

## Các lỗi/chỗ hở đã xử lý thêm trong lượt audit này

### Export Loki

Legacy `tests/phaseb_gate.py::loki_export` bắt exception, in lỗi và vẫn trả counts;
đã tái hiện mọi query thất bại mà hàm trả bình thường cả ba counts=0. Cách
`cur=last+1` còn có thể bỏ sót dòng trùng timestamp ở ranh giới page; khi
`last<=cur` có thể ngừng sớm. Không khẳng định các đợt cũ đã bị mất log; đây là
đường lỗi đã chứng minh tồn tại.

`ml/loki_export_verified.py` là đường mới: query các khoảng [start,end), chia
nhỏ khoảng khi chạm limit; nếu một timestamp vẫn bão hòa thì fail thay vì đoán
đã đủ. API lỗi/warnings/out-of-range/HTTP hoặc OPA rỗng đều không được đánh dấu
thành công. Có export audit và hash file. Loki quy định start inclusive, end
exclusive và limit là số dòng tối đa. [Grafana Loki API](https://grafana.com/docs/loki/latest/reference/loki-http-api/)
LogCLI chính thức cũng xử lý overlap ở page boundary do có nhiều dòng cùng
timestamp. [Source LogCLI](https://github.com/grafana/loki/blob/main/pkg/logcli/query/query.go)

Đã thử đọc Loki thật 5 giây lịch sử: 82 Envoy, 43 OPA, BFF=0, exporter passed.
BFF rỗng không tự là lỗi vì audit stream không nhất thiết có sự kiện trong mỗi
5 giây. Phép thử này không phát request vào ứng dụng, không phải pilot BOLA,
không chứng minh mọi log đã được ingestion hay retention đầy đủ.

### Ground truth có thể kiểm lại

`tests/verified_bola_collector.py` giữ JSON response đã parse của own-list và
measurement trong thư mục riêng quyền hạn chế, kèm canonical hash. Raw response
hash cũ được giữ riêng; hai hash không đồng nhất do chuẩn hóa JSON.

Nhãn location phải có đúng carId của xe đã xác minh, email chủ xe, cấu trúc
vehicleLocation và tọa độ hữu hạn trong miền hợp lệ. Email đúng hoặc HTTP 200
riêng lẻ không còn đủ. Contract body này cần được pilot xác minh trên image
thực tế; khác schema thì dừng để review, không nới điều kiện ngầm.

Sau collection, replay xác minh own-list UUID/VIN, request object/path, nội dung
và nhãn response. `ml/verified_collection.py` chặn build nếu thiếu/sai evidence
hoặc export audit. Preparation mang hash evidence vào schema; loader sau đó
kiểm chúng. Evidence chỉ offline để kiểm nhãn, không thêm vào feature A/B.
Đây là contract của challenge owner-only lab; không tổng quát nonowner thành
attack trên ứng dụng có chia sẻ/delegation. [OWASP BOLA](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/)

### Runtime snapshot

`tests/collection_runtime.py` đọc metadata deployment/image và policy ConfigMap
ở cả hai cluster; yêu cầu Rego khớp source. Trước/sau pilot phải cùng snapshot;
thay đổi thì chặn build. Không sửa policy, không restart pod. Snapshot ConfigMap
và image không tự chứng minh mọi OPA process đã load đúng hay 100% hop có mTLS.

## Điều kiện phải hoàn thành trước bộ dữ liệu chính

1. Pilot verified chạy thật qua owner/response/trace/export/feature/preparation;
   kiểm lại nhãn và tỷ lệ bị exclude, không chỉ EXIT=0.
2. Collector nền có cùng actor thực sự đọc object hợp lệ và benign khó trong
   khi attack chạy; kiểm coverage từng actor/workflow, không skip thiếu xe.
3. Lịch campaign/split/variant khóa trước: đủ history, pair không qua partition,
   calibration/selection riêng, holdout thực sự chưa dùng và đủ đơn vị độc lập.
4. Nhãn attack-origin tách exploit-outcome: giữ failed/blocked/unverified với lý
   do, không lặng lẽ gán benign hoặc chỉ chọn successful sau khi nhìn kết quả.
   Quy tắc subset chính/phụ chốt trước theo đề cương.
5. Tính giờ nền hợp lệ từ thời gian thực đã qua QA, có xử lý gián đoạn/session
   hết hạn; không cộng washout/clock time một cách mặc định. Pilot timeout 5h
   không phải generator liên tục150h; session BFF source có tuổi tối đa6h.
6. Khóa feature/model/evaluation protocol cho dataset mới; ước lượng power trên
   development rồi mới xác nhận độc lập. Không gia hạn confirmation tới khi CI
   dương. Kiểm giá trị B bằng A/B cùng deadline và HTTP controls.

Các khuyến nghị lấy mẫu, nhãn, shortcut và đánh giá theo thời gian có cơ sở từ
[Arp et al., USENIX Security 2022](https://www.usenix.org/conference/usenixsecurity22/presentation/arp).

Bản verified sửa những lỗi xác định được và thêm bằng chứng kiểm lại. Nó chưa
biến pilot thành full campaign và không bảo đảm A+B hơn A. Chưa nên lấy kết quả
benchmark legacy hiện chạy làm bằng chứng xác nhận pipeline mới.
