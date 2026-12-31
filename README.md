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

Mã băm của từng file: `SHA256SUMS`.

## Dựng lại từ log thô, so với file CSV

- env1: dựng lại được 43801/43801 dòng, trùng khớp cả 16 đặc trưng
- v1120: dựng lại được 38066/38066 dòng, trùng khớp cả 16 đặc trưng
- env2: dựng lại được 108010/108010 dòng, trùng khớp cả 16 đặc trưng
- H5: dựng lại được 25236/25236 dòng, trùng khớp cả 16 đặc trưng
- H5b: dựng lại được 12812/12812 dòng, trùng khớp cả 16 đặc trưng
- H6: dựng lại được 45923/45923 dòng, trùng khớp cả 16 đặc trưng
- H7: dựng lại được 19129/19129 dòng, trùng khớp cả 16 đặc trưng
- B2: dựng lại được 22798/22798 dòng, trùng khớp cả 16 đặc trưng

## Log và kết quả bổ sung

Các thư mục đợt thu ở trên (`env1` đến `B2`) là dữ liệu của file CSV. Ngoài ra nhánh này có:

- `eval-results/runs-raw/`: log các đợt đánh giá, gồm B1 và B2
- `eval-results/*.zip`: các gói kết quả
- `results/`: log và kết quả các đợt thử. Log H6, H7 trùng với thư mục `H6`, `H7` nên không lặp lại, chỉ có phần thêm như log BFF.
- `train/`: các mô hình đã thử. Mô hình cuối nằm ở nhánh `master`.
- `zt-fix-20261223/`: log OPA khi sửa phần Zero Trust

Cookie phiên và chữ ký JWT được thay bằng `REDACTED`. Kiểm tra toàn bộ: `sha256sum -c SHA256SUMS`.
