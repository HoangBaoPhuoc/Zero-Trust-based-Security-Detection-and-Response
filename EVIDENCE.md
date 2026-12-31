# Dữ liệu và bằng chứng cho phần ML

## Train và test từ một file

`ml-dataset/kltn-dataset.csv` có 315.775 cửa sổ 5 phút, 16 đặc trưng: `split=train` là 7 đợt thu (384 ca tấn công, cột `cv_fold` là cách chia 5 fold), `split=test` là đợt B2 (72 ca).

```bash
pip install numpy==2.5.5 pandas==3.1.1 scikit-learn==1.9.1 xgboost==3.4.1 joblib==1.6.0
python ml/train_from_csv.py cv   --model xgb   # 365/384 ca, 2,09 báo động giả/ngày
python ml/train_from_csv.py test --model xgb   # 61/72 ca, 3,98 báo động giả/ngày
```

Mô hình đã chốt: `train/final-xgb-20261223/model.joblib`, mã băm ghi trong `FROZEN.sha256` cùng thư mục.

## Log thô

Log thô tạo ra file CSV nằm ở nhánh `raw-logs` (khoảng 3,8 GB), mỗi đợt một thư mục:

```bash
git clone --depth 1 --single-branch -b raw-logs https://github.com/HoangBaoPhuoc/Zero-Trust-based-Security-Detection-and-Response.git raw-logs
cd raw-logs && sha256sum -c SHA256SUMS
```

Mỗi đợt có log OPA (`opa.jsonl.gz`), log Envoy (`envoy.jsonl.gz`) và nhật ký dùng để gán nhãn (kế hoạch tấn công, yêu cầu đã gửi, lưu lượng nền). Không kèm log mà mã trích đặc trưng không đọc (BFF, WAF, hệ thống). Thư mục `B2` có thêm log các ngày trước đó vì cần lịch sử "ai đã mở đối tượng nào". Chữ ký JWT trong log đã được che từ lúc thu.

Mã băm của từng file log: `docs/raw-logs.SHA256SUMS`.

## Dựng lại từ log thô, so với file CSV

- env1: dựng lại được 43801/43801 dòng, trùng khớp cả 16 đặc trưng
- v1120: dựng lại được 38066/38066 dòng, trùng khớp cả 16 đặc trưng
- env2: dựng lại được 108010/108010 dòng, trùng khớp cả 16 đặc trưng
- H5: dựng lại được 25236/25236 dòng, trùng khớp cả 16 đặc trưng
- H5b: dựng lại được 12812/12812 dòng, trùng khớp cả 16 đặc trưng
- H6: dựng lại được 45923/45923 dòng, trùng khớp cả 16 đặc trưng
- H7: dựng lại được 19129/19129 dòng, trùng khớp cả 16 đặc trưng
- B2: dựng lại được 22798/22798 dòng, trùng khớp cả 16 đặc trưng

## Log và kết quả đánh giá đầy đủ

Nhánh `raw-logs` còn có log thô các đợt đánh giá (`eval-results/runs-raw`), kết quả các đợt thử (`results/`), các mô hình đã thử (`train/`) và các gói zip kết quả.

Trong bản đưa lên, mật khẩu tài khoản test được đọc từ `.env` (biến `CRAPI_PILOT_PASSWORD`), cookie phiên và chữ ký JWT được thay bằng `REDACTED`. Vì vậy `b1/run_b1.sh` và `b2/bg_start_b2.sh` không còn khớp mã băm trong `KHOA-TRUOC-KHI-CHAY.sha256`: chỉ dòng mật khẩu thay đổi.
