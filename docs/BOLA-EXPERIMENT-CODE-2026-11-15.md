# Pipeline A/B mới: cách chạy và giới hạn

## Những gì đã implement

`ml/http_experiment_data.py` đọc dataset của builder sửa lỗi và HTTP cache,
kiểm hash nguồn/cache/ledger, chạy lại collection gate, tạo A_strong. Feature
bổ sung gồm method/route, route mới, object history 30 phút/2 giờ, object chưa
xuất hiện trong history trước window_start, và tỷ lệ ba route family định
trước của ứng dụng. OPA/owner/nhãn không tham gia tính chúng. Khoảng thời gian
nửa mở; sự kiện tương lai không tham gia. Episode/pair được namespace theo
ledger để không trùng giữa các đợt, chỉ là metadata split/bootstrap.

`ml/bola_experiment.py` train bốn cấu hình A, A+B, A_strong, A_strong+B bằng
XGBoost và báo tất cả, không tự chọn winner. Có baseline object count, new count,
object density, PDP deny; shuffled fit labels; coverage/missingness-only diagnostic;
TreeSHAP theo raw margin (tối đa 2000 selection windows, cùng sample).

Trainer bắt buộc schema/hash/allowlist và ba thư mục dataset riêng cho fit,
calibration, selection. Kiểm split tăng theo thời gian, buffer >=7500 giây,
history >=7200 giây, matched pair không qua partition; loại toàn bộ pair có
holdout khỏi development. Nếu filter làm mất một arm, dừng thay vì train trên
đối chứng thiếu. Các positive BFLA/lateral và nhãn không xác định bị chặn.

Ngưỡng chọn từ calibration negatives; advance qua score ties, chấm bằng float64.
Report tách recall theo đường ROC ở FPR mục tiêu với recall/FPR tại ngưỡng frozen.
CI dùng paired temporal superblocks và gộp block khi pair bắc cầu. Ít hơn bốn
block hoặc quá nhiều bootstrap draw chỉ có một lớp thì không báo CI có ý nghĩa.
Report số actor/episode/pair, không khẳng định các episode đều độc lập.

Bundle khóa model/schema/feature order/code hash/cutoff và phiên bản thư viện runtime. `score` là batch shadow,
không cần nhãn để dự đoán. `confirm` chỉ chấm bằng model/ngưỡng cũ, không fit hay
calibrate; từ chối dữ liệu trước model freeze/buffer, dataset/pair development
bị dùng lại. Xem artifact dự đoán và report để review, không có deploy tự động.

## Lệnh dùng từ thư mục repo

Mặc định cho collection mới và A_strong preparation:

```bash
bash scripts/run_bola_experiment.sh
```

Không chạy thêm khi phiên tmux `bola-collection-corrected` đang chờ/đang thu.
Wrapper gọi collector reviewed đã khóa, chờ benchmark cũ, sau đó prepare
`$OUT/experiment-data`. Không auto-train từ một pilot nhỏ.

Nếu đã có dataset reviewed:

```bash
$HOME/ml-venv/bin/python ml/http_experiment_data.py \
  --dataset results/your-collection/dataset \
  --out results/your-collection/experiment-data
```

Prepare hiện yêu cầu ledger/plan ở `dataset.parent/traffic`, đúng layout collector.
Schema có hash các nguồn gốc; giữ chúng để loader kiểm provenance. Đây là
artifact trong workspace, chưa phải dataset portable đã đóng gói riêng.

Tạo protocol thực tế từ `docs/BOLA-DEVELOPMENT-PROTOCOL.example.json`, thay ba
path ví dụ bằng các dataset development đủ điều kiện, giữ thời gian/buffer.
Path tương đối được resolve theo thư mục chứa protocol. File ví dụ chưa khóa
lịch collection, chưa phải chứng cứ có dữ liệu và không tự phát traffic.

```bash
$HOME/ml-venv/bin/python ml/bola_experiment.py develop \
  --protocol docs/your-development-protocol.json --out results/your-development-models

$HOME/ml-venv/bin/python ml/bola_experiment.py score \
  --bundle results/your-development-models/bundle.joblib \
  --dataset results/your-selection/experiment-data --out results/your-batch-shadow

$HOME/ml-venv/bin/python ml/bola_experiment.py confirm \
  --bundle results/your-development-models/bundle.joblib \
  --datasets results/your-future-confirmation/experiment-data \
  --out results/your-confirmation-evaluation
```

Mọi output mới phải dùng thư mục chưa tồn tại; không ghi đè model/dataset cũ.

## Giới hạn còn lại cần nói rõ

- Đã kiểm qua fixture, gồm train → calibration → selection → batch score và
  frozen confirmation; chưa phải kết quả model trên dataset live schema mới.
- Pilot reviewed có 4 actor, 12 BOLA, một workflow, warmup 30 phút. Không được
  ép tách nó thành ba tập hợp lệ rồi coi đủ dữ liệu train/confirmation. Phải thu
  thêm development theo protocol; chưa có generator nền hỗn hợp đủ150h mới.
- Collector cũ và model legacy được giữ nguyên. Không đưa vector mới vào score.py
  legacy; không thay chính sách hoặc parser đang được benchmark cũ tham chiếu.
- Event time không chứng minh ingestion availability. `availability_verified`
  vẫn false; batch scorer chưa phải dịch vụ Loki shadow mới. Cần kiểm deadline
  quan sát và overhead trước khi tích hợp vận hành.
- Chưa nối nguồn quyền-object có xác thực; E không có trong model chính.
- Không dùng B-observability gate để bác bỏ tương tác A–B. Trạng thái không thấy
  khác biệt phân bố B chỉ là mô tả thống kê, không khóa việc train/evaluate.
- Recurring actor/object có thể gây phụ thuộc ngoài temporal blocks; báo counts
  và giới hạn, chưa xác nhận power hoặc số lần thử độc lập chỉ từ số run_id.
- `confirm` khóa model/ngưỡng nhưng chưa tự xác thực preregistration của lịch lấy mẫu.
  Phải khóa collection protocol tương lai riêng; report ghi điều này chưa được xác minh.
- Confirmation report không tự tuyên bố hoàn thành đề cương: >=100 lượt độc lập,
  >=150h nền hợp lệ, arrival-time và shadow validation còn cần chứng cứ riêng.

## Verification

78 test mới/hồi quy qua trong `ml-venv`; 22 test mới kiểm HTTP controls,
provenance/schema, split/pair/holdout, threshold ties, block bootstrap và end-to-end.
Dữ liệu fixture chỉ kiểm implementation, không được dùng làm kết quả BOLA thực tế.

## Bổ sung review 2

Chặn cùng variant family xuất hiện dưới cả `train:` và `holdout:` trong một
hoặc nhiều development partition. Bundle lưu các family đã dùng; confirmation
không thể báo chúng là unseen chỉ bằng cách đổi prefix. Có thêm regression
cho overlap nội bộ/cross-partition và confirmation. Tổng 78 test qua.

Bản code trước sửa và toàn bộ file trong freeze cũ được lưu nguyên hash tại
`results/bola-code-review2-20261115/snapshot/`. Queue cũ hủy trước traffic;
manifest mới là `BOLA-EXPERIMENT-REVIEW2-2026-11-15.sha256`.
