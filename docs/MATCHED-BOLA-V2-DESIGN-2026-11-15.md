# Thiết kế thu dữ liệu BOLA v2 — 15/11/2026

## Các thay đổi chính

- Cùng ba tài khoản victim01/02/03, mỗi tài khoản có xe được xác minh qua API own-list, đóng cả vai hợp lệ và attack. Không cần cấp thêm xe, đổi role hay đổi policy trong đợt đang chạy.
- Primary: `GET /identity/api/v2/vehicle/{id}/location`. Mỗi pair cùng actor và method/route/nhịp/số request/số object/device. Một arm đọc xe chính mình, arm kia đọc xe của owner khác có fixture độc lập. Thứ tự arm/actor random với seed đã ghi trước traffic.
- 12 episode (6 benign + 6 BOLA), 4 request mỗi episode = 48 request đo. Đây là pilot tính khả thi, không phải 100 lượt tấn công hay nghiệm thu ML.
- Stage burst đầu: cả xe mình và xe khác đều chưa được đọc trực tiếp bằng location dưới tài khoản này trong pilot. Stage slow sau: cả hai đã được đọc trong stage trước. Chỉ so sánh arm trong cùng stage; pace và familiarity bị ghép giữa stage nên chưa suy tác dụng riêng từng yếu tố. Dữ liệu dài cần thiết kế thêm các tổ hợp độc lập nếu muốn suy tác dụng đó.
- Vehicle list chứa UUID trong response, không có trong path. “Mới” ở đây là lần đầu xuất hiện trong lịch sử đường dẫn quan sát của parser, không phải tuyên bố người dùng chưa biết UUID hay chưa có quyền.
- Ownership verified bằng own-list qua phiên của owner và email trong response location. HTTP 200 đơn lẻ không đủ. Khác owner chỉ được dùng dưới hợp đồng owner-only của fixture crAPI đã khai báo; không áp quy tắc này vào hệ có sharing/delegation tùy ý.

## Nhánh report

Code hỗ trợ một nhánh report tạo nhiều object hợp lệ mới, nhưng **chưa bật trong pilot chính**. BFF hiện `_MECHANIC_PREFIXES` giới hạn mechanic_report cho mechanic/admin, còn các actor có xe dùng role user. Bật ngay sẽ không có đối chứng owner-read hợp lệ. Nhánh đó phải có pilot kiểm quyền/workflow riêng; không nới quyền chỉ để làm BOLA thành công. Không coi report đã được xác nhận sống.

## Vận hành và nhãn

- Chờ `QUALITY_AND_EXPORT_OK chunk=8` của đợt cũ và không còn generator đang chạy. Kiểm lại hash trước traffic; khóa pilot mới bằng flock. Mỗi request mới còn kiểm generator cũ để phát hiện xung đột.
- Cookie/config chứa credential nằm ở thư mục tạm mode 700 và được dọn khi kết thúc. File kết quả không ghi token/cookie.
- Warmup ≥30 phút, có dashboard và đọc bài đăng công khai thật; washout 360 giây trước episode đầu và giữa các episode, kể cả tail cuối. Không gộp dữ liệu v1/v2 thành một version.
- Mỗi request có UUID ngẫu nhiên cho x-request-id và x-correlation-id theo cùng một cách cho mọi nhãn. Không gửi nhãn, owner, phase hay pair ID trong request. X-correlation-id chỉ là khóa telemetry không phụ thuộc nhãn.
- Probe sớm ghép client correlation UUID→OPA x-request-id→Envoy để phát hiện proxy đổi ID; không ghép theo thời gian gần nhau. Probe thất bại thì dừng trước phép đo dài.
- Labels offline từ đúng request ID + actor + method/path + phản hồi đã xác minh. Setup, không khớp, không biết kết quả và cửa sổ chứa hai episode khác nhau bị loại có thống kê; không tự đổi thành benign. Background hợp lệ trong cửa sổ có attack vẫn giữ nhãn attack đúng quy tắc đề cương.
- Trace coverage yêu cầu ≥95% cho từng arm **và từng episode**, nên episode chỉ 4 request phải đủ cả 4. Cần cả HTTP tương ứng và OPA decision có principal hợp lệ. Không có episode nào được mất toàn bộ cửa sổ đặc trưng.
- A/B tách nguồn. Parser mới tính cả ID bài đăng chuỗi mờ; public không đồng nghĩa “không phải object”. Không dùng owner/nhãn/pair/request ID/phase/QA làm feature.

## Mã và cách chạy

- `tests/matched_bola_v2.py`: tạo plan, probe log, fixture/traffic/ground truth và gate cân bằng.
- `ml/matched_features_v2.py`: parser object v2, ghép request chính xác, gate trace và bảng đặc trưng tách nguồn.
- `scripts/run_matched_bola_v2.sh`: chờ đợt cũ, kiểm freeze, chạy pilot, xuất log và dựng bảng. Không train/deploy hay tự chạy campaign 150 giờ.
- `tests/test_matched_bola_v2.py`: tests thiết kế, quyền/phản hồi, unknown/mixed labels, ID rewriting, source separation, mô phỏng toàn pilot và end-to-end tạo feature.

```bash
# Chỉ tạo kế hoạch, không có traffic:
~/ml-venv/bin/python tests/matched_bola_v2.py --plan-only --out results/new-plan-v2
# Runner luôn chờ đợt cũ, kể cả gọi ngay bây giờ:
bash scripts/run_matched_bola_v2.sh
```

Plan chính cuối cùng: `results/matched-bola-v2-final-plan-20261115/plan.json`.
`results/matched-bola-v2-plan-20261115/plan.json` là bản preview ban đầu có report, đã giữ lại để phân biệt lịch sử, không dùng chạy.

## Thiết kế thu dài sau pilot — chưa tự khởi động

Một lịch cụ thể để đánh giá trước khi khóa campaign:

- 25 khúc ×6 giờ =150 giờ nền hợp lệ; không cộng giờ gián đoạn/thấp chất lượng. Mục tiêu cố định 10 pair/khúc =250 episode BOLA độc lập và250 benign pair-matched. Không tính request/cửa sổ chồng lấn thành lượt độc lập.
- Trong mỗi khúc có ≥30 phút warmup, gap≥360 giây giữa episode, background có hành vi object hợp lệ trên chính actor. Mọi background cũng có ledger request để kiểm quyền/trace. Tính đủ thời gian thực thi +gap trước khi chốt schedule, không để collector cắt mất lượt.
- Dự kiến fit c0001–c0012, buffer c0013, calibration c0014–c0016, buffer c0017, xác nhận c0018–c0025. Một matched pair phải nằm trọn trong cùng khúc/partition; buffer 6 giờ dài hơn lịch sử tối đa2 giờ +cửa sổ5 phút.
- Khóa parser/A/B/params/ngưỡng trước c0018; pattern holdout chỉ phát sinh ở confirmation, không dùng fit hoặc chọn model. Đối chứng HTTP đầy đủ, B gốc primary, B mở rộng secondary; báo mọi cấu hình đã đăng ký.
- Không triển khai lịch này trước khi pilot qua gate, kiểm quyền/report nếu có, kiểm phương sai B và freeze protocol dài riêng. Pilot không được đổi nhãn thành test xác nhận sau khi xem kết quả.
- Nghiệm thu cần recall/FPR/CI/holdout/negative control/SHAP và shadow riêng. Vẫn có thể cho kết quả B không bổ sung thông tin; không chỉnh dữ liệu để ép B thắng.

## Trạng thái

Đã triển khai và kiểm thử offline; pilot thật chờ đợt cũ. Chưa có xác nhận về HTTP response/trace coverage trên thiết kế mới. Nếu endpoint, quyền hoặc correlation không đạt, runner ghi FAILED/BLOCKED và dừng, giữ evidence để sửa đúng nguyên nhân; không bypass.
