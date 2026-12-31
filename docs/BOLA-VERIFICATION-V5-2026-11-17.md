# crAPI BOLA v5 — sửa các mục audit

## Phạm vi và semantics

Runner mới: `bash scripts/run_thesis_collection_v5.sh`. Dùng protocol `THESIS-COLLECTION-V5.example.json`, giữ version=4 cho hợp đồng origin/outcome và thêm require_actor_sessions=true. Hai workflow vehicle location và mechanic report, actor là user thường có tài nguyên riêng, không có quyền admin/mechanic/soc-analyst. Đây là fixture owner-only của lab, không phải oracle quyền tổng quát cho ứng dụng có delegation/sharing. ID mục tiêu lấy từ inventory/creation để tạo phép đo đối chứng; không tuyên bố collector này tự khám phá ID bằng black-box.

Origin attack là một request cố tình đọc object trái quyền theo fixture; không đồng nghĩa exploit thành công. Outcome chỉ xác nhận đọc trái quyền khi response 200 khớp object/chủ sở hữu và dữ liệu mong đợi. 403/404 là denied_or_unavailable, không được báo exploit thành công. Own read phải xác minh thành công; 401, lỗi app, lỗi transport hoặc response không xác minh được dừng collection. Không thay quyền hay policy để làm test qua.

## Các thay đổi

- Phiên mới trước mỗi cặp own/foreign, cùng một phiên trong cả cặp; dashboard setup có washout trước đo. Budget tối đa 25 phút và được kiểm trước traffic theo tổng lịch/request timeout. Không retry/relogin giữa cặp; quá budget dừng. Setup/background tự đăng nhập lại ngoài cửa sổ đo khi phiên cũ tới 15 phút. Điều này tránh phụ thuộc một cookie sống suốt lịch trên 6 giờ, không nới TTL BFF.
- Mỗi login phải ghép cookie hiện hành với user_login audit của BFF theo SID, kiểm đúng username/email, có crapi-user và không có role đặc biệt. Cookie chỉ là khóa ghép, không tự chứng minh identity. Lưu summary SID hash và role tối thiểu; không lưu cookie/token vào summary, không đưa proof/role/owner/label vào features.
- Replay kiểm actor/session, hai arm cùng phiên, không dùng lại phiên cho pair khác, budget và khoảng washout. Feature build đối chiếu summary với BFF log đã export. Nguồn tin cậy là BFF/Loki của lab; không tuyên bố payload JWT được decode offline là đã xác minh chữ ký. Raw exports vẫn chứa dữ liệu nhạy cảm theo hợp đồng log sẵn có, không phải bản phát hành công khai.
- V4 Client dừng ngay sau khi lưu response/ledger nếu measurement không hợp lệ. Đường lỗi curl giữ response thực tế của request lỗi trước khi ghi ledger, không dùng pending body của request trước. Dataset lỗi không được tiếp tục train.
- crapi_bola.sh kiểm đúng UUID, email khớp mục tiêu discovery và tọa độ hợp lệ; lỗi transport hay một target không xác minh được đều fail. Đây là smoke scenario legacy, không thay gate ownership/roles/trace của v5.
- Bốn standalone localhost prototype bola_* dưới services/bola-detector/attacks ngừng chạy trước network qua cả CLI/API. Chúng không có đủ ground truth để tạo dataset đúng; bản lịch sử còn trong source, runner v5 thay thế chức năng vehicle/report. Không còn cho phép vô tình sinh metadata từ các prototype đó rồi coi như dữ liệu v5.
- Cập nhật README, manifest mới, source hashes trong feature schema và kiểm isolation nhận diện thêm collector/probe mới. Không thay manifest lịch sử, dataset/model cũ hoặc policy triển khai.

## Kiểm chứng

- 117 test chạy: **113 qua, 4 skipped**. Bao gồm test mô phỏng end-to-end cả hai workflow với clock dài hơn 6 giờ, 40 episode/160 measurement/20 pair, replay ownership/outcome/session; fail-fast; response lỗi curl; từ chối quyền đặc biệt; chứng cứ quyền không khớp export; legacy vehicle response sai ID/owner/tọa độ.
- Probe live: `results/bola-v5-live-20261117T015623Z/result.json`: **8/8** own/foreign reads qua trên 2 tài khoản thường, gồm cả vehicle và report. Có 4 own_read_verified và 4 unauthorized_read_verified. Lỗ hổng ứng dụng đích được giữ để đo; đây không phải kết quả chặn BOLA.
- `trace-and-role-audit.json`: **14/14** request chuẩn bị/đọc có OPA correlation chính xác; 2 session role proof khớp BFF exported log. `envoy-opa-trace-audit.json`: cả 8 request đọc đều khớp entity/method/path/status và có OPA+Envoy, không thiếu request.
- Probe không phát hành training dataset, không dùng cửa sổ rút ngắn làm nghiệm thu. Chưa chạy campaign v5 nhiều giờ trên lab; phần dài đã kiểm bằng mô phỏng, chưa phải số liệu vận hành dài. Chưa chứng minh A+B > A, FPR, overhead hoặc 150h/100 đơn vị độc lập.

## Chạy và giới hạn

Runner dùng output mới có timestamp, khóa lab, kiểm manifest và runtime snapshot trước/sau; password lấy từ CRAPI_PILOT_PASSWORD (mặc định fixture của lab). Không chạy cùng generator khác. Giữ release-check.log, actor-sessions, response-evidence, raw export và dataset audit. Protocol vẫn development-only; không tự train, promote hoặc đổi model. Dự kiến thời gian thực dài hơn 7,13 giờ vì thêm setup/washout mỗi pair; đừng dùng mốc lịch cũ để hẹn giờ hoàn tất.

Các mục audit BOLA đã được xử lý ở code và kiểm thử nêu trên. Không suy diễn thành mọi hạng mục đề cương hoặc mọi lỗi của repository đã đóng. Bằng chứng dài hạn cần một lượt thu mới theo v5; dữ liệu lịch sử không được tự đổi nhãn/tái chứng nhận.

## Cập nhật 17/11 — lần chạy thử v5 dừng ở warmup (401 từ crapi-community)

`results/thesis-v5-validation-20261117T020603Z` dừng ở `GET /community/.../posts/recent?limit=10` (401 `{"error":"Unauthorized"}`), phiên vẫn hợp lệ (dashboard cùng actor trả 200 trước đó 1 giây). Nguồn 401 là crapi-community, không phải BFF/OPA: log của nó ghi `FindAuthorByEmail ... write tcp ...->postgresdb-openstack:30432: broken pipe`. Cùng dấu vết ở 16/11 02:11 và 10:04 và 17/11 02:10, luôn là request community đầu tiên sau khoảng không có lưu lượng community ≥ ~25 phút (kết nối pool tới Postgres bên OpenStack bị rớt khi nhàn rỗi). Đây là lỗi hạ tầng/giao thức chạy, không phải lỗi nhãn hay phiên.

Sửa: `warm_community()` trong `tests/matched_bola_v2.py`, chạy ở pha setup (nhãn `excluded_setup`, mọi actor như nhau, tối đa 3 lần, vẫn dừng nếu 401 kéo dài). Khúc đo không retry. Test v5 mô phỏng 401 đầu tiên của mỗi actor và vẫn qua. Manifest được băm lại cho 3 file; bản cũ `.pre-community-warmup`. Chưa chạy lại live sau sửa.
