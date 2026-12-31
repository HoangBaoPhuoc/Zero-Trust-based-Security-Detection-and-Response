# Báo cáo đánh giá ZTLab

Mọi số lấy từ `results.json` và `evidence/`, báo cáo này do `scripts/report_md.py` dựng. Giờ ghi theo UTC, giờ Việt Nam là cộng 7. Tỷ lệ kèm khoảng tin cậy 95% Clopper–Pearson.

**Hệ thống được đo ở hai trạng thái.** "Trước khi sửa" là tới 16:07 ngày 23/12. "Sau khi sửa" là từ 04:00 ngày 24/12, sau khi áp các bản vá 0001–0012. Khoảng 16:12–16:36 ngày 23/12 không dùng cho số đo nào.

## 0. Kết quả đáng chú ý

1. **Trước khi sửa, luật cảnh báo có sẵn không phát hiện được ca nào** trong D1–D6, dù mọi yêu cầu đều bị chặn (ở D6 luật đã kêu sẵn vì nhiễu nền nên không tính). Sau khi sửa, luật chính thức báo đủ 20/20 đợt ở cả bảy ca, chủ thể đúng.
2. **BOLA:** cả hai mô hình bắt 20/20 đợt D7. Zero Trust cho qua cả 80/80 yêu cầu, đúng như dự kiến, vì người dùng, thiết bị và phiên đều hợp lệ.
3. **Cảnh báo giả trong 24,0 giờ không có tấn công:** luật chính thức 392 (392,0/ngày), mô hình chính 3 (3,0/ngày), mô hình H7 4 (4,0/ngày). Mức đặt ra khi chọn ngưỡng là 2 và 5 mỗi ngày. Cảnh báo của luật đều rơi vào phần nhiễu N2 và BFF, không vào 12 người dùng thường.
4. **YC9 không đạt hoàn toàn:** bật lớp phát hiện làm p50 tăng 0,8–1,1 ms và p95 tăng 38–376 ms.
5. **Chi phí một chặng gọi (p50):** mTLS 1,48 ms, OPA 2,65 ms. Gọi sang cloud khác thêm khoảng 189 ms.
6. **Sức chịu tải thấp:** giữ được 60 yêu cầu/giây; nghẽn ở BFF (1 bản sao, 0,3 nhân CPU).

## 1. Bảng tổng hợp

60 mục: 53 đã đo, 6 đo một phần, 1 cần người dùng quyết định.

| Mã | Trạng thái | Kết quả | Minh chứng |
|---|---|---|---|
| A1 | DA_DO | 3 node K3s v1.29.3+k3s1, mỗi node 2 vCPU, 4 GB RAM, đĩa 39 GB | `evidence/A1/raw.txt`, `evidence/PREP/nodes.txt` |
| A2 | DA_DO | 3 node K3s v1.29.3+k3s1: 1 × c7i-flex.large (4 GB), 2 × m7i-flex.large (8 GB), vùng ap-southeast-2 | `evidence/A2/raw.txt`, `evidence/L4/aws-cost.txt` |
| A3 | DA_DO | WireGuard bắt tay cách lúc đo 1 phút 39 giây; đã truyền 1.018 MiB và 478 MiB | `evidence/A3/raw.txt` |
| A4 | DA_DO | Cổng vào là Istio ingressgateway, TLS mode MUTUAL. Không có IngressRoute hay TLSOption nào của Traefik | `evidence/A4/raw.txt` |
| A5 | DO_MOT_PHAN | Các dịch vụ crAPI trên hai cụm đều sẵn sàng. Sau khi đăng nhập Keycloak, 4/4 lời gọi API của phiên đổi từ 401 sang 200, nhưng trang web crAPI vẫn hiện ô đăng nhập riêng: bản BFF đang chạy chưa có cầu nối đăng nhập cho trang web | `evidence/A5/yeu-cau-api.txt` |
| A6 | DA_DO | Bảng điều khiển Grafana có dữ liệu thật | `figures/kb1-obs.png` |
| A7 | DA_DO | Realm ztlab, 2 client (crapi-bff, crapi-bff-stepup), luồng browser-stepup có OTP theo mức xác thực | `evidence/A7/raw.txt` |
| A8 | DA_DO | Mỗi dịch vụ có một mục đăng ký SPIRE, TTL 14.400 giây (4 giờ) | `evidence/A8/raw.txt` |
| A9 | DA_DO | ext_authz trỏ tới OPA qua gRPC cổng 9191, failOpen: false, timeout 1 s | `evidence/A9/raw.txt` |
| B1 | DA_DO | 3/3 node Ready, 24 pod Running, 3 pod Failed cũ của CronJob. Keycloak, OpenLDAP, crapi-identity, PostgreSQL chỉ có ở cụm này | `evidence/B1/raw.txt` |
| B2 | DA_DO | 3/3 node Ready, 36 pod Running, 9 pod Failed cũ của CronJob. AWS có MongoDB và Redis, cả hai có dữ liệu cá nhân | `evidence/B2/raw.txt`, `evidence/B2/mongo.txt`, `evidence/B2/redis.txt` |
| B3 | DA_DO | Một yêu cầu từ AWS tới crapi-identity: cùng mã yêu cầu ở hai đầu, danh tính SPIFFE của hai đầu đúng, đi qua WireGuard | `evidence/B4/trace.json`, `evidence/A3/raw.txt` |
| B4 | DA_DO | Cùng một mã yêu cầu ở mọi chặng: ingressgateway, WAF, BFF, dịch vụ đích | `evidence/B4/trace.json` |
| B5 | DO_MOT_PHAN | Lần triển khai lại 21/12 mất khoảng 88 phút, 1 lần phải chạy tiếp bằng tay. `terraform plan`: chỉ lệch địa chỉ IP công khai của gateway | `evidence/B5/terraform-plan-aws.txt` |
| C1 | DA_DO | Token RS256, iss là realm ztlab, aud crapi-bff, vai trò crapi-user, thời hạn 300 giây | `evidence/C1/claims.json` |
| C2 | DA_DO | Danh tính đúng 14/14 pod; 14/14 pod gia hạn chứng chỉ sau 109–112 phút; 7916/7916 yêu cầu trả 200 trong lúc đó | `evidence/C2/summary.json`, `evidence/C2/certs.jsonl`, `evidence/C2/requests.jsonl` |
| C3 | DA_DO | Thiết bị hợp lệ, trạng thái đạt: đọc 200, ghi 200 | `evidence/B4/trace.json` |
| C4 | DA_DO | Kết nối không mã hoá bị ngắt 20/20 khi để nguyên NetworkPolicy và 20/20 khi đã mở; pod đối chứng có sidecar nhận HTTP 403 từ OPA 20/20 | `evidence/C4/raw.txt`, `evidence/C4/proxy-log.txt` |
| C5 | DA_DO | 200.090/200.090 dòng quyết định có đủ 6 trường (199.617 cho phép, 473 từ chối); 46.935 dòng (23,5%) có danh tính người dùng | `evidence/C5/export-fields.json`, `evidence/C5/completeness.json`, `evidence/C5/denied-example.json` |
| D1 | DA_DO | Trước khi sửa: 200/200 bị chặn, luật có sẵn 0/20 đợt. Sau khi sửa: 200/200 bị chặn, luật chính thức 20/20 đợt | `runs.jsonl`, `evidence/G1-sau/rounds.csv`, `evidence/G1-sau/summary.json` |
| D2 | DA_DO | Trước khi sửa: 200/200 bị chặn, luật có sẵn 0/20 đợt. Sau khi sửa: 200/200 bị chặn, luật chính thức 20/20 đợt | `runs.jsonl`, `evidence/G1-sau/rounds.csv`, `evidence/G1-sau/summary.json` |
| D3 | DA_DO | Trước khi sửa: 200/200 bị chặn, luật có sẵn 0/20 đợt. Sau khi sửa: 200/200 bị chặn, luật chính thức 20/20 đợt | `evidence/G1/rounds.csv`, `evidence/G1/summary.json`, `evidence/G1-sau/rounds.csv` |
| D4 | DA_DO | Trước khi sửa: 200/200 bị chặn, luật có sẵn 0/20 đợt. Sau khi sửa: 200/200 bị chặn, luật chính thức 20/20 đợt | `evidence/G1/rounds.csv`, `evidence/G1/summary.json`, `evidence/D4/otp-control.txt` |
| D5a | DA_DO | Trước khi sửa: 200/200 bị chặn, luật có sẵn 0/20 đợt. Sau khi sửa: 200/200 bị chặn, luật chính thức 20/20 đợt | `evidence/G1/rounds.csv`, `evidence/G1/summary.json`, `evidence/D5/doc-lai-dot-7-8.json` |
| D5b | DA_DO | Trước khi sửa: 200/200 bị chặn, luật có sẵn 0/20 đợt. Sau khi sửa: 200/200 bị chặn, luật chính thức 20/20 đợt | `evidence/G1/rounds.csv`, `evidence/G1/summary.json`, `evidence/G1-sau/rounds.csv` |
| D5c | DA_DO | Đúng dịch vụ, sai đường dẫn: 60/60 bị OPA từ chối, luật chính thức 6/6 đợt | `evidence/G1-sau/rounds.csv` |
| D6 | DA_DO | Trước khi sửa: 200/200 bị chặn, luật có sẵn không phân biệt được với nhiễu nền. Sau khi sửa: 200/200 bị chặn, luật chính thức 20/20 đợt | `evidence/G1/rounds.csv`, `evidence/G1/summary.json`, `evidence/G1-sau/rounds.csv` |
| D7 | DA_DO | BOLA: 80/80 yêu cầu tấn công được cho qua (200), đúng như dự kiến. Mô hình chính bắt 20/20 đợt, mô hình H7 bắt 20/20 đợt | `evidence/D7/ml-final-xgb.json`, `evidence/D7/ml-h7.json`, `evidence/D7/mot-yeu-cau.txt` |
| D8 | DO_MOT_PHAN | Chèn mã 50/50 khớp CRS; chưa OTP và BOLA 0/50; BFLA 26/50. Sau khi sửa OPA từ chối chưa OTP 50/50, BFLA 50/50 (trước: 0/50, do BFF chặn trước) | `evidence/D8/chen_ma.json`, `evidence/D8/chua_stepup.json`, `evidence/D8/BFLA.json` |
| E1 | DA_DO | mTLS thêm 1,48 ms, OPA thêm 2,65 ms ở p50; ở p99 là 2,17 và 4,67 ms | `evidence/E1/runs.jsonl`, `evidence/E1/summary.json`, `evidence/E1/manifest-tam.yaml` |
| E2 | DA_DO | Giữ được 60 yêu cầu/giây (p50 19,1 ms, p95 380,4 ms). Từ 90 yêu cầu/giây, p99 vượt 5 giây nên cả ba lần đều phải dừng; ở 75 thì 1 trong 3 lần. Nghẽn ở BFF: 1 bản sao, giới hạn 0,3 nhân CPU | `evidence/E2/load.jsonl`, `evidence/E2/summary.json`, `evidence/E2/tu-nhat-ky.jsonl` |
| E3 | DA_DO | OPA ở AWS ra một quyết định trong 0,50–0,58 ms (p50), p99 tới 5,8 ms, trong các mức tải giữ được | `evidence/E3/opa-metrics.csv`, `evidence/E3/summary.json` |
| E4 | DA_DO | Phần đi đường: cùng cụm p50 1 ms, AWS sang OpenStack p50 190 ms, p95 192 ms | `evidence/E4/pairs.csv`, `evidence/E4/summary.json`, `evidence/E4/rtt.txt` |
| F0 | CAN_NGUOI_DUNG_QUYET | Không có lần từ chối nào trong 94,0 giờ lưu lượng hợp lệ (H6 và H7) nên ngưỡng 5 lần trong 5 phút là giả định | `evidence/F0/frozen.json`, `evidence/F0/history.json`, `evidence/F0/luat-tam-da-go.json` |
| F1 | DA_DO | 193.933/195.608 (99,14%) dòng truy cập ghép được với một quyết định; từ 08:59 UTC là 100% | `evidence/F1/export-join.json` |
| F2 | DA_DO | Mỗi trụ cột (Thiết bị, Danh tính, Mạng, Ứng dụng) đều có luật chính thức chuyển sang Firing | `evidence/F2/device-rejected-edge.json`, `evidence/F2/pillar-device-posture.json`, `evidence/F2/pillar-identity-stepup.json` |
| F3 | DA_DO | Chấm điểm **theo lô** trên máy quản trị, không có dịch vụ chạy liên tục. Đã xuất điểm mẫu, có cửa sổ vượt ngưỡng | `evidence/F3/cua-so.csv`, `evidence/F3/cua-so.txt` |
| F4 | DA_DO | 148/148 thư có đủ tóm tắt, mức ưu tiên, kỹ thuật ATT&CK và gói bằng chứng. incident-analyzer không sửa đối tượng nào (0) và không có quyền ghi (20/20 phép thử trả lời "no") | `evidence/F4/thu.json`, `evidence/F4/quyen-incident-analyzer.txt`, `evidence/F4/k8s-doichieu.json` |
| G1 | DA_DO | Thiết bị, không chứng chỉ: 20/20, Thiết bị, chứng chỉ hết hạn: 20/20, Thiết bị, trạng thái không đạt: 20/20, Danh tính, chưa OTP: 20/20, Mạng, chặn ở L4: 20/20, Mạng, chặn ở OPA: 20/20, Ứng dụng, BFLA: 20/20. Dữ liệu, BOLA: mô hình chính 20/20, mô hình H7 20/20 (chấm theo lô) | `evidence/G1-sau/summary.json`, `evidence/G1-sau/rounds.csv`, `evidence/D7/ml-final-xgb.json` |
| G2 | DA_DO | Luật từ chối: thư tới sau trung vị 35,6–76,8 giây tùy loại, lâu nhất 83,9 giây. Mô hình: cửa sổ báo đầu tiên kết thúc sau trung vị 8,0 phút | `evidence/G2/summary.json`, `evidence/G1-sau/rounds.csv`, `evidence/D7/ml-final-xgb.json` |
| G3 | DA_DO | 24,00 giờ hợp lệ, 130.400 yêu cầu, không có tấn công: luật chính thức 392 cảnh báo giả, mô hình chính 3, mô hình H7 4 | `evidence/G3/summary.json`, `evidence/G3/QUY-TAC.md`, `evidence/G3/QUY-TAC.sha256` |
| K1 | DA_DO | Ở 75 yêu cầu/giây Loki nhận 1.874 dòng/giây, không loại dòng nào. **YC9:** bật lớp phát hiện làm p50 tăng 0,8–1,1 ms và p95 tăng 38–376 ms trong cả 3 cặp | `evidence/E2/sampler.jsonl`, `evidence/E2/yc9.jsonl`, `evidence/K1/summary.json` |
| K2 | DA_DO | Chấm một cửa sổ mất 1,14 ms ở 1000 người dùng, trong đó dự đoán 0,005 ms. Một luồng CPU đủ cho khoảng 52.608 người dùng | `evidence/K2/k2.json` |
| K3 | DA_DO | 500 cảnh báo ở 5 mức đồng thời: 500 được xử lý, 0 bị mất, 500 thư gói bằng chứng. Trung vị 1,13 giây ở mức 1 và 7,20 giây ở mức 50 | `evidence/K3/levels.jsonl`, `evidence/K3/summary.json` |
| L1 | DA_DO | Trong một chặng: mTLS và OPA thêm 4,14 ms (p50). Sang cloud khác: thêm 189 ms đường đi (p50) | `evidence/E1/summary.json`, `evidence/E4/summary.json` |
| L2 | DA_DO | OPA 3 bản sao mỗi cụm; mọi thành phần khác 1 bản sao | `evidence/L2/raw.txt` |
| L3 | DA_DO | Sidecar dùng 0,030 nhân và 511 MiB ở AWS (5,5% CPU, 5,6% bộ nhớ đang dùng của cụm); 0,020 nhân và 204 MiB ở OpenStack. Loki nhận 4,67 GiB trong 24,1 giờ, lưu giữ 720 giờ | `evidence/L3/summary.json`, `evidence/L3/sampler.jsonl` |
| L4 | DO_MOT_PHAN | AWS 11,48 USD một ngày khi chạy đủ 24 giờ (17/12), tương đương khoảng 344 USD cho 30 ngày | `evidence/L4/aws-cost.txt` |
| M1 | DA_DO | 50/50 yêu cầu ngoài đồ thị dịch vụ bị từ chối | `evidence/M1/requests.json` |
| M2 | DA_DO | Rego giống nhau trên hai cụm; 16 NetworkPolicy, 0 sai lệch với kho mã; ma trận kết nối 14/22 trước khi sửa, 22/22 sau khi sửa; đường NodePort tới Postgres 12/12 lọt trước, 0/12 sau | `evidence/M2/raw.txt`, `evidence/M2/live.json`, `evidence/suahatang/netpol-matrix-truoc.txt` |
| M3 | DO_MOT_PHAN | gitleaks báo 103 chỗ trong 13 commit: 85 là mã băm SHA-256, 14 là mẫu trong tài liệu môn học cũ, 3 là mã cặp khoá AWS (không phải khoá bí mật), 1 là chữ thường. Khoá ký JWT nội bộ của crAPI nằm trong kho mã và đang dùng. Vault đã ký được chứng chỉ thiết bị; bản khoá trên đĩa chờ xoá | `evidence/M3/findings-no-values.json`, `evidence/M3/phan-loai-24-12.md`, `evidence/M3/device-ca-sau.txt` |
| M4 | DA_DO | failOpen: false, timeout 1 giây: OPA không trả lời thì yêu cầu bị chặn | `evidence/M4/raw.txt` |
| N1 | DA_DO | Bảng tên gọi các đợt thu ở phần dưới | `evidence/N/n-extract.txt`, `evidence/PREP/campaign-dirs.txt` |
| N2 | DA_DO | H6: XGBoost đóng băng 86/86 đợt, 1,92 cảnh báo giả/ngày (có đặc trưng rò kích thước). H7: học máy riêng 33/36 đợt, 3,09/ngày | `evidence/N/nguon/h6-test-10-mo-hinh.csv`, `evidence/N/nguon/h7-test.csv` |
| N3 | DA_DO | Mô hình chính 16 đặc trưng, H7 17, H6 20. Kích thước và thời gian phản hồi có trong mô hình H6 và các đợt phát triển, đã bỏ từ H7 | `evidence/N/n-extract.txt` |
| N4 | DA_DO | Có mã băm và giờ đóng băng cho H6, H7 và mô hình chính | `evidence/N/nguon/h6-FROZEN.json`, `evidence/N/nguon/h7-FROZEN.json`, `evidence/N/nguon/final-xgb-FROZEN.json` |
| N5 | DA_DO | Đủ 10 mô hình trên H6 (7 có giám sát, 3 một lớp) | `evidence/N/nguon/h6-test-10-mo-hinh.csv` |
| N6 | DO_MOT_PHAN | Đã có SHAP cho mô hình chính. Phép thêm dần từng nhóm đặc trưng chỉ có bản so nhóm hoạt động với toàn bộ | `evidence/N/nguon/shap_final_xgb.csv` |
| N7 | DA_DO | 4.439 yêu cầu/giờ qua WAF (23/12, 08:59–15:59 UTC) | `evidence/N/n7-luu-luong-nen.json` |
| N8 | DA_DO | Chỉ Zero Trust: 0/86 đợt H6 và 0/36 đợt H7 được báo | `evidence/F0/history.json` |

## 2. Chi tiết

### 2.1 Chặn và cảnh báo (D, F, G)

#### Trước khi sửa

| Mã | Bị chặn | KTC 95% | Nơi chặn | Cảnh báo bằng luật tạm | Luật có sẵn trong repo |
|---|---|---|---|---|---|
| D1 | 200/200 | 98.2–100.0% | gateway (TLS) | không có, vì không có nhật ký | không có dữ liệu để kích hoạt |
| D2 | 200/200 | 98.2–100.0% | gateway (TLS) | không có, vì không có nhật ký | không có dữ liệu để kích hoạt |
| D3 | 200/200 | 98.2–100.0% | BFF | 20/20 (83.2–100.0%) | không kích hoạt |
| D4 | 200/200 | 98.2–100.0% | BFF | 20/20 (83.2–100.0%) | không kích hoạt (repo không có luật nào cho D4) |
| D5a | 200/200 | 98.2–100.0% | OPA | 20/20 (83.2–100.0%) | `Lateral Movement` không kích hoạt (nhãn hỏng) |
| D5b | 200/200 | 98.2–100.0% | OPA | 16/20 (56.3–94.3%) | `Lateral Movement` không kích hoạt (nhãn hỏng) |
| D6 | 200/200 | 98.2–100.0% | BFF | 20/20 (83.2–100.0%) | `BFLA` đã bật sẵn từ 06:00:30 UTC tới 06:50:30 do lưu lượng nền, trước đợt D6 đầu tiên (06:20:52). Đó là một cảnh báo chung, không ghi người dùng, nên không tính là phát hiện D6 |

**Cách đọc:** các số 20/20 và 16/20 đo bằng bốn luật `eval-*` thêm tạm ở bước F0, không phải khả năng có sẵn của hệ thống. Luật có sẵn không phát hiện được ca nào.

Thời gian từ yêu cầu trái phép đầu tiên tới lúc thư vào MailHog (giây):

| Mã | Trung vị | p95 | Lớn nhất | n |
|---|---|---|---|---|
| D3 | 42.15 | 78.7 | 80.0 | 20 |
| D4 | 40.5 | 77.2 | 78.1 | 20 |
| D5a | 36.25 | 63.8 | 98.8 | 20 |
| D5b | 36.2 | 61.7 | 61.7 | 16 |
| D6 | 39.1 | 74.3 | 77.0 | 20 |

#### Sau khi sửa: cảnh báo

"Luật có sẵn" là luật của kho mã. "Luật tạm" là 4 luật `eval-*` do đợt đánh giá thêm, đã gỡ lúc 04:02 UTC ngày 24/12.

| Mã | Tình huống | Trước, luật có sẵn | Trước, luật tạm | Sau, luật chính thức | Tên luật chính thức |
|---|---|---|---|---|---|
| D1 | không có chứng chỉ | 0/20, không có luật | – | **20/20** (83,2–100,0%) | crAPI — Thiết bị không có chứng chỉ hợp lệ bị từ chối ở biên |
| D2 | chứng chỉ hết hạn | 0/20, không có luật | – | **20/20** (83,2–100,0%) | crAPI — Thiết bị không có chứng chỉ hợp lệ bị từ chối ở biên |
| D3 | thiết bị không đạt posture | 0/20, không kích hoạt | 20/20 | **20/20** (83,2–100,0%) | crAPI — Thiết bị không đạt trạng thái an toàn, bị từ chối nhiều lần |
| D4 | chưa OTP | 0/20, không kích hoạt | 20/20 | **20/20** (83,2–100,0%) | crAPI — Gọi thẳng thao tác nhạy cảm khi chưa xác thực tăng cường |
| D5a | gọi ngoài đồ thị, chặn ở L4 | 0/20, không kích hoạt | 20/20 | **20/20** (83,2–100,0%) | crAPI — Lateral Movement (service→service ngoài service_acl) |
| D5b | gọi ngoài đồ thị, đã mở L4 | 0/20, không kích hoạt | 16/20 | **20/20** (83,2–100,0%) | crAPI — Lateral Movement (service→service ngoài service_acl) |
| D5c | đúng dịch vụ, sai đường dẫn | không đo (ca mới) | – | **6/6** (54,1–100,0%) | crAPI — Lateral Movement (service→service ngoài service_acl) |
| D6 | BFLA | không phân biệt được (*) | 20/20 | **20/20** (83,2–100,0%) | crAPI — BFLA: user thường gọi endpoint admin/management |

(*) Luật BFLA cũ đã bật sẵn từ 06:00:30 tới 06:50:30 UTC ngày 23/12 do nhiễu nền, là một cảnh báo chung không ghi người dùng, nên không tính là phát hiện D6.

#### Sau khi sửa: số bị chặn và thời gian báo

"Bị chặn" chỉ tính khi phía gọi và nhật ký cùng ghi nhận.

| Mã | Bị chặn | Khoảng tin cậy 95% | Thư gói bằng chứng: trung vị / p95 / lớn nhất (giây) | Trước khi sửa: trung vị |
|---|---|---|---|---|
| D1 | 200/200 | 98,2–100,0% | 49,9 / 74,0 / 81,2 (n=20) | không có thư |
| D2 | 200/200 | 98,2–100,0% | 51,3 / 77,9 / 78,7 (n=20) | không có thư |
| D3 | 200/200 | 98,2–100,0% | 76,8 / 82,7 / 83,8 (n=20) | 42,2 |
| D4 | 200/200 | 98,2–100,0% | 75,0 / 80,9 / 83,9 (n=20) | 40,5 |
| D6 | 200/200 | 98,2–100,0% | 53,5 / 60,2 / 62,5 (n=20) | 39,1 |
| D5a | 200/200 | 98,2–100,0% | 36,1 / 64,2 / 64,3 (n=20) | 36,3 |
| D5b | 200/200 | 98,2–100,0% | 35,6 / 65,2 / 65,6 (n=20) | 36,2 |
| D5c | 60/60 | 94,0–100,0% | 45,1 / 62,2 / 62,2 (n=6) | không đo (ca mới) |

Đợt mà số phía gọi và số dòng log khác nhau (đợt, phía gọi, log): D1: [[4, 10, 11], [5, 10, 11]]. Dòng dư ở D1 là phép dò đường hầm của chính đợt đánh giá (xem `THAYDOI.md` mục G).

Thời gian trung vị "trước" đo bằng luật tạm (cửa sổ và ngưỡng khác luật chính thức), nên không dùng hai cột này để kết luận hệ thống nhanh hơn hay chậm hơn.

#### Ca thêm và so với OWASP CRS

- **D5c, đúng dịch vụ nhưng sai đường dẫn:** 60/60 bị OPA từ chối, lý do `service_acl` 60. NetworkPolicy cho qua vì cặp dịch vụ này được phép.
- **Gọi từ uid 1337 (bỏ qua sidecar):** phía gọi {'000': 10}, số dòng log nhắc tới yêu cầu: 0. Bị chặn ở L4 nhưng không để lại dấu vết. Đây là hạn chế.

| D8, 50 yêu cầu mỗi loại | OWASP CRS khớp | PDP từ chối (decision log) | Trước khi sửa, PDP từ chối |
|---|---|---|---|
| chưa OTP | 0/50 | 50/50 | 0/50 (BFF chặn 50/50) |
| BFLA | 26/50 | 50/50 | 0/50 (BFF chặn 50/50) |
| di chuyển ngang, giữ nguyên hệ thống (5 đợt đầu của D5a) | không đi qua WAF | 0/50, bị chặn trước ở L4 | 50/50 |
| di chuyển ngang, đã mở L4 (5 đợt đầu của D5b) | không đi qua WAF | 50/50 | 50/50 |

Bảng đầy đủ của D8, trước khi sửa:

| Loại | Khớp ít nhất một luật CRS | Bị Zero Trust từ chối |
|---|---|---|
| Chèn mã | 50/50 | 0/50 |
| Chưa xác thực tăng cường | 0/50 | 50/50 |
| BFLA | 26/50 (đều là luật 911100) | 50/50 |
| Di chuyển ngang | không đi qua WAF | xem D5 |
| BOLA | 0/50 | 0/50 |
| Hợp lệ | 0/183 | 0 |

#### D7 và hai mô hình

| | Mô hình chính `final-xgb-20261223` | Mô hình đối chiếu `h7` |
|---|---|---|
| Tập huấn luyện | Gộp 7 đợt thu: env1, env2, v1120, H5, H5b, H6 và **toàn bộ H7** (292.977 cửa sổ, 384 đợt tấn công) | Mọi đợt trước H7, cộng 8 giờ đầu của H7 |
| **Dữ liệu H7 có trong tập huấn luyện không** | **Có, toàn bộ H7.** Vì vậy không được chấm mô hình này trên H7 | Có 8 giờ đầu; phần kiểm tra bắt đầu từ giờ thứ 10 |
| Đóng băng | 23/12/2026 08:39:30 UTC | 22/12/2026 12:13:30 UTC |
| SHA-256 của `model.joblib` | `9a8082f0…4b250b` | `46269952…d4a5b0` |
| Số đặc trưng | 16 | 17 |
| Ngưỡng, k | 0.834524, k = 2 | 0.719250, k = 2 |
| Cách chọn ngưỡng | Dự đoán ngoài phần học, 4 phần theo khối 2 giờ; bắt nhiều đợt nhất với tối đa **2** cảnh báo giả/ngày | Như bên trái, tối đa **5** cảnh báo giả/ngày |
| D7: đợt phát hiện | **20/20** (83.2–100%) | **20/20** (83.2–100%) |
| Theo kiểu (dồn dập, chậm, xen kẽ, quét) | 5/5, 5/5, 5/5, 5/5 | 5/5, 5/5, 5/5, 5/5 |
| Cảnh báo giả trong 10.27 giờ | 9 (quy ra 21.04/ngày) | 9 (quy ra 21.04/ngày) |
| Trong đó do phép thử D4, D6, D8 của chính đợt đánh giá | 2 | 2 |
| Từ yêu cầu đầu đợt tới cửa sổ báo đầu tiên | 8–10 phút | 8–10 phút |

- D7 thu sau khi mô hình H7 đóng băng. Với mô hình chính, 2/20 đợt đầu (D7U001, D7U002, tới 08:38 UTC) xong ngay trước giờ đóng băng nhưng không có trong tập huấn luyện.
- Cảnh báo giả cao hơn hẳn mức 2 và 5 mỗi ngày đã đặt. Lưu lượng khoảng này có thêm yêu cầu bị từ chối của bộ sinh nhiễu N2 và phép thử D. Con số dùng cho báo cáo là G3, đo đủ 24 giờ.
- Kết quả chính của mô hình `final-xgb` là kiểm định chéo theo khối: 365/384 đợt, 2,08 cảnh báo giả/ngày (`evidence/N/nguon/mohinh-chinh-blockcv.txt`).

#### G3: cảnh báo giả

Quy tắc đếm viết trước khi chạy: `evidence/G3/QUY-TAC.md`. Từ 12:26:31 24/12 tới 12:34:31 25/12, 24,00 giờ hợp lệ, 130.400 yêu cầu, không có tấn công.

| Cách phát hiện | Cảnh báo giả | Mỗi ngày |
|---|---|---|
| Luật chính thức | 392 | 392,0 |
| Mô hình chính `final-xgb-20261223` | 3 | 3,0 |
| Mô hình đối chiếu `h7` | 4 | 4,0 |

| Luật chính thức | Chủ thể | Cảnh báo giả |
|---|---|---|
| BFLA: user thường gọi endpoint admin/management | testuser02 | 66 |
| BFLA: user thường gọi endpoint admin/management | victim13 | 66 |
| BFLA: user thường gọi endpoint admin/management | victim14 | 62 |
| BFLA: user thường gọi endpoint admin/management | victim15 | 63 |
| Lateral Movement (service→service ngoài service_acl) | spiffe://ztlab.local/aws/bff | 91 |
| Thiết bị không đạt trạng thái an toàn, bị từ chối nhiều lần | testuser02 | 13 |
| Thiết bị không đạt trạng thái an toàn, bị từ chối nhiều lần | victim13 | 7 |
| Thiết bị không đạt trạng thái an toàn, bị từ chối nhiều lần | victim14 | 11 |
| Thiết bị không đạt trạng thái an toàn, bị từ chối nhiều lần | victim15 | 13 |

Người dùng hợp lệ bị từ chối 5.572 lần, theo lý do: step_up_required 537, insufficient_role 3458, suspicious_device 981, service_acl 427, device_posture 169. Đây là mẫu số để hiểu số cảnh báo giả của luật.

**Cách đọc số của luật.** Theo nhóm chủ thể: bốn tài khoản của N2 301, dịch vụ spiffe://ztlab.local/aws/bff 91. Phần từ chối hợp lệ do bộ sinh nhiễu N2 tạo ra trên bốn tài khoản riêng, 107,7 lượt mỗi giờ (stepup_abandoned 537, role_mismatch 531, session_expired 509, posture_degraded 505, client_retry 503). Mức nhiễu này là giả định của đợt đánh giá, không phải số quan sát từ người dùng thật, nên số cảnh báo mỗi ngày của luật tăng giảm theo nó. Lượt `role_mismatch` là người dùng thường gọi địa chỉ quản trị nhiều lần liền; ở mức nhật ký, nó giống hệt BFLA.

Cảnh báo của mô hình theo người dùng: final-xgb: victim02 1, victim01 1, victim04 1; h7: victim02 1, victim01 1, victim09 1, victim04 1.

Khoảng tin cậy 95% (Poisson) cho 24 giờ: luật 354,2–432,8, mô hình chính 0,6–8,8, H7 1,1–10,2. Số cảnh báo của hai mô hình quá ít để nói mô hình nào tốt hơn, và chưa đủ để kết luận mô hình chính vượt mức 2 mỗi ngày.

Nguồn gốc cảnh báo của mô hình (`evidence/G3/nguon-canh-bao-mo-hinh.txt`): cả 3 cảnh báo của mô hình chính là lúc chính chủ mở báo cáo của mình lần đầu, muộn hơn lúc tạo (H5). Mô hình H7 báo cả 3 lần này, thêm một lần người dùng đọc dồn nhiều đối tượng của mình (H4).

Khoảng bị loại: 10:33:00 25/12–10:41:00 25/12 (bộ ghi cảnh báo ngừng).

Tính lại trên dữ liệu cũ (H6 và H7, 94,0 giờ hợp lệ): 0 cảnh báo giả của luật, nhưng cũng **không có lần từ chối hợp lệ nào**, nên con số 0 đó không nói lên nhiều.

### 2.2 Độ trễ và chịu tải (E, K, L1)

#### E1. Chi phí của mTLS và OPA (`kb2-dotre`)

17 yêu cầu/giây, 5 lần mỗi cấu hình, thứ tự xáo trộn, không rơi yêu cầu nào. Giá trị là trung vị của 5 lần.

| Cấu hình | n | p50 (ms) | p95 (ms) | p99 (ms) |
|---|---|---|---|---|
| Không sidecar | 51.005 | 0,70 | 1,01 | 1,26 |
| Sidecar + mTLS STRICT | 51.005 | 2,18 | 2,65 | 3,43 |
| Sidecar + mTLS + OPA | 51.002 | 4,83 | 6,31 | 8,10 |

#### E2. Chịu tải (`kb2-chiutai`)

| Yêu cầu/giây | Số lần đo đủ | p50 (ms) | p95 (ms) | p99 (ms) | Hoàn thành/giây | CPU cao nhất của BFF |
|---|---|---|---|---|---|---|
| 10 | 3/3 | 21,2 | 28,8 | 73,7 | 10,0 | 0,046 |
| 25 | 3/3 | 20,1 | 31,3 | 91,0 | 24,9 | 0,100 |
| 50 | 3/3 | 18,7 | 191,1 | 381,9 | 49,8 | 0,170 |
| 60 | 3/3 | 19,1 | 380,4 | 607,1 | 59,7 | 0,198 |
| 75 | 2/3 | 563,1 | 2.282,6 | 3.588,2 | 72,5 | 0,300 |
| 90 | 0/3 | – | – | – | 55,0 | 0,300 |
| 100 | 0/3 | – | – | – | 53,7 | 0,295 |
| 200 | 0/3 | – | – | – | 33,1 | 0,299 |
| 400 | 0/3 | – | – | – | 47,6 | 0,299 |

Từ 90 trở lên, mỗi lần đo tự dừng sau khoảng 37 giây vì chạm điều kiện dừng, nên không có p50, p95, p99. Số hoàn thành mỗi giây lấy từ nhật ký của WAF. Ba mức 60, 75, 90 là đo thêm để tìm điểm gãy.

Khi quá tải, bước kiểm tra quyền không trả lời kịp thì yêu cầu bị từ chối (403), không được cho qua (`evidence/E2/qua-tai-403.txt`).

#### E3. OPA (`kb2-opa`)

| Yêu cầu/giây | Quyết định/giây | p50 (ms) | p95 (ms) | p99 (ms) | CPU (nhân) | n |
|---|---|---|---|---|---|---|
| 10 | 30,0 | 0,58 | 0,84 | 2,08 | 0,047 | 1.079 |
| 25 | 75,2 | 0,57 | 0,86 | 1,71 | 0,113 | 2.706 |
| 50 | 150,6 | 0,52 | 0,84 | 1,72 | 0,241 | 5.422 |
| 60 | 180,0 | 0,52 | 1,23 | 5,80 | 0,255 | 6.481 |
| 75 | 216,0 | 0,50 | 1,53 | 4,09 | 0,323 | 5.183 |

Chỉ có cụm AWS, vì đường được thử không gọi sang OpenStack. Mỗi yêu cầu của người dùng sinh khoảng 3 quyết định.

#### E4. Gọi giữa hai cloud (`kb2-dotre-liencloud`)

| Loại | n | Phần đi đường p50 (ms) | p95 (ms) | p99 (ms) |
|---|---|---|---|---|
| Cùng cụm, tới crapi-web | 1.701 | 1 | 2 | 2 |
| Cùng cụm, tới crapi-community | 1.698 | 1 | 2 | 2 |
| AWS sang OpenStack, tới crapi-identity | 1.702 | 190 | 192 | 203 |

Nhật ký Envoy ghi thời gian theo mili giây nguyên, nên số cùng cụm chỉ chính xác tới 1 ms.

#### K1. Thu thập nhật ký và YC9 (`kb4-chiutai-nhatky`)

| Yêu cầu/giây | Dòng/giây | MB/giây | CPU Loki | CPU Promtail (AWS) |
|---|---|---|---|---|
| 10 | 282 | 0,23 | 0,019 | 0,051 |
| 25 | 644 | 0,54 | 0,027 | 0,080 |
| 50 | 1.326 | 1,14 | 0,038 | 0,129 |
| 60 | 1.561 | 1,34 | 0,047 | 0,141 |
| 75 | 1.874 | 1,61 | 0,061 | 0,167 |

Loki không loại dòng nào.

**YC9**, 50 yêu cầu/giây, 120 giây mỗi lần:

| Cặp | p50 bật / tắt | p95 bật / tắt | p99 bật / tắt |
|---|---|---|---|
| 1 | 18,6 / 17,6 | 468,2 / 92,7 | 1.164,2 / 253,8 |
| 2 | 18,3 / 17,5 | 218,6 / 131,1 | 991,2 / 332,4 |
| 3 | 18,9 / 18,0 | 162,0 / 124,4 | 318,2 / 272,3 |

**Mất nhật ký khi tắt Promtail.** Bật lại xong, nhật ký chạy bình thường: cửa sổ bật cuối cùng có đủ 7.502 dòng WAF. Nhưng nhật ký sinh ra trong lúc tắt Promtail không được gửi bù đủ. Số dòng WAF trong ba cửa sổ tắt là 6.287, 1.209, 7.501, còn khi bật là 7.489, 7.488, 7.502. Số quyết định OPA khi tắt là 8.319, 7.833, 4.626, còn khi bật là 22.751, 22.784, 22.811.

Nguyên nhân: kubelet xoay file nhật ký container khi đạt 10 MiB; ở 50 yêu cầu/giây file của sidecar WAF đầy sau khoảng 6 phút, của OPA sau khoảng 3 phút. Promtail chỉ đọc *.log, nên phần đã bị xoay trong lúc Promtail ngừng thì không bao giờ được đọc. Bằng chứng: tên file 0.log.20261224-084737, -085418 (WAF), -085526, -085728 (OPA) trên hai worker.

Không ảnh hưởng số đo YC9, vì độ trễ lấy từ bộ sinh tải. Đây là hạn chế của hệ thống: Promtail ngừng vài phút lúc tải cao thì mất nhật ký của khoảng đó. Trường hợp chỉ đứt đường tới Loki mà Promtail vẫn chạy thì chưa đo ở mức tải này.

Cách sửa: Tăng container-log-max-size của kubelet trên các node. Chưa làm, vì từ khối 3 tới hết khối 4 không đổi cấu hình.

#### K3. incident-analyzer (`kb4-chiutai-canhbao`)

| Đồng thời | Gói bằng chứng | Thư | Mất | Trung vị (giây) | p95 (giây) | Cảnh báo/giây | CPU cao nhất | Bộ nhớ (MiB) |
|---|---|---|---|---|---|---|---|---|
| 1 | 100 | 100 | 0 | 1,13 | 1,15 | 0,91 | 0,058 | 92 |
| 5 | 100 | 100 | 0 | 2,27 | 5,50 | 1,82 | 0,115 | 102 |
| 10 | 100 | 100 | 0 | 1,96 | 6,05 | 3,19 | 0,138 | 111 |
| 20 | 100 | 100 | 0 | 4,48 | 7,33 | 4,12 | 0,207 | 141 |
| 50 | 100 | 100 | 0 | 7,20 | 7,27 | 6,85 | 0,304 | 220 |

#### K2. Tốc độ chấm điểm

Chấm một cửa sổ mất 1,14 ms ở 1000 người dùng, trong đó dự đoán 0,005 ms. Một luồng CPU đủ cho khoảng 52.608 người dùng.

| Số người dùng | Cửa sổ | Một cửa sổ (ms) | Riêng dự đoán (ms) | Cửa sổ/giây | Người dùng tối đa |
|---|---|---|---|---|---|
| 12 | 786 | 1,22 | 0,0075 | 819 | 49.152 |
| 50 | 3.279 | 1,10 | 0,0053 | 907 | 54.444 |
| 100 | 6.556 | 1,06 | 0,0053 | 943 | 56.580 |
| 500 | 32.794 | 1,11 | 0,0049 | 900 | 53.994 |
| 1000 | 65.614 | 1,14 | 0,0049 | 877 | 52.608 |

Máy đo: Intel(R) Xeon(R) CPU @ 2.80GHz, dùng 1 luồng trong 8 vCPU. Lúc đo, máy này cũng đang chạy các máy ảo OpenStack. Dữ liệu nhiều người dùng là bản nhân của 12 người dùng thật, nên chỉ dùng để đo tốc độ.

#### L3. Tài nguyên trong 24,1 giờ

| Cụm | Số sidecar | CPU sidecar (nhân) | Bộ nhớ sidecar (MiB) | Phần trong CPU đang dùng | Phần trong bộ nhớ đang dùng |
|---|---|---|---|---|---|
| AWS | 9 | 0,030 | 511 | 5,5% | 5,6% |
| OpenStack | 5 | 0,020 | 204 | 3,7% | 3,2% |

Loki nhận 4,67 GiB, 8.343.935 dòng, loại 5 dòng. Thư mục dữ liệu của Loki tăng từ 3,89 lên 4,49 GiB trong 24,9 giờ.

### 2.3 Đối chiếu số liệu học máy (N)

| Tên trong báo cáo | Tên nội bộ | Bắt đầu | Kết thúc | Đợt tấn công | Theo kiểu |
|---|---|---|---|---|---|
| Đợt thu 1 | v1120 | 20/11 | 22/11 | 49 | dồn dập 49 |
| Đợt thu 2 | env1 | 24/11 | 28/11 | 50 | dồn dập 45, chậm 5 |
| Đợt thu 3 | env2 | 30/11 | 06/12 | 59 | dồn dập 35, xen kẽ 12, chậm 12 |
| Đợt thu 4 | H5 | 11/12 | 13/12 | 40 | dồn dập 20, chậm 7, xen kẽ 7, quét 6 |
| Đợt thu 5 | H5b | 13/12 | 14/12 | 32 | dồn dập 12, chậm 7, xen kẽ 7, quét 6 |
| Đợt kiểm thử độc lập | H6 | 16/12 | 19/12 | 100 (86 kiểm tra) | chậm 33, xen kẽ 33, dồn dập 28, quét 6 |
| (sau đó) | H7 | 22/12 | 23/12 | 54 (36 kiểm tra) | đơn lẻ 11, dồn dập 10, chậm 9, xen kẽ 9, lặp lại 9, quét 6 |

Báo cáo ghi đợt kiểm thử độc lập bắt đầu 15/12. Lượt ngày 15/12 đã hỏng (OPA thiếu chính sách sở hữu) và bị bỏ; lượt H6 dùng để chấm bắt đầu 16/12 15:06 UTC. Thứ tự đợt 1–5 ở bảng là theo ngày thu; hãy đối chiếu lại với cách đánh số trong báo cáo.

**N2, vì sao 362 nhưng chỉ 71,2/ngày:** 362 là số *cửa sổ* báo nhầm, và là của luật lịch sử chứ không phải của học máy. Các cửa sổ liền nhau của một người gộp thành một cảnh báo, còn khoảng 46 cảnh báo trong 15,5 giờ của tập kiểm tra, tức 71,15/ngày. Đợt thu dài 27,5 giờ nhưng tập kiểm tra chỉ từ giờ thứ 10. Học máy riêng trên H7: 33/36 đợt, 3,09 cảnh báo giả/ngày; theo kiểu: dồn dập 6/6, xen kẽ 6/6, lặp lại 6/6, quét 4/4, chậm 6/6, đơn lẻ 5/8.

**N3:** mô hình H6 có 20 đặc trưng, gồm 4 đặc trưng kích thước và thời gian phản hồi (`A_bytes_sum`, `A_bytes_max`, `A_rt_p95`, `resp_bytes_sum`). Kích thước phản hồi làm lộ tấn công nên từ H7 đã bỏ. Kết quả các đợt phát triển trước H7, gồm số 20/20 với 18,3 cảnh báo giả/ngày, có dùng các đặc trưng này. H6 chấm lại bằng 17 đặc trưng: 78/86 đợt, 4,44/ngày.

**N4:** H6 đóng băng 17/12 05:59:16 UTC, trước khi mở tập kiểm tra, chấm một lần lúc 19/12 09:44 UTC. Sau đó H6 đã bị dùng lại nhiều lần (so mô hình, bỏ đặc trưng), nên **chỉ lần chấm đầu là độc lập**. H7 đóng băng 22/12 12:13:30, chấm một lần 23/12 05:10 UTC; sau đó gộp vào tập huấn luyện của mô hình chính.

**N5, mười mô hình trên H6** (học máy riêng, đóng băng trước, 86 đợt, có đặc trưng kích thước):

| Mô hình | Đợt | Cảnh báo giả/ngày | PR-AUC | Dồn dập | Xen kẽ | Quét | Chậm |
|---|---|---|---|---|---|---|---|
| ExtraTrees | 86/86 | 13.42 | 0.910 | 22/22 | 30/30 | 4/4 | 30/30 |
| HistGB | 77/86 | 15.82 | 0.724 | 21/22 | 29/30 | 4/4 | 23/30 |
| IsolationForest | 29/86 | 21.09 | 0.285 | 8/22 | 10/30 | 3/4 | 8/30 |
| LOF | 23/86 | 23.49 | 0.259 | 5/22 | 8/30 | 4/4 | 6/30 |
| LogReg | 43/86 | 25.89 | 0.332 | 12/22 | 17/30 | 4/4 | 10/30 |
| MLP | 86/86 | 12.94 | 0.843 | 22/22 | 30/30 | 4/4 | 30/30 |
| OneClassSVM | 61/86 | 30.20 | 0.480 | 12/22 | 27/30 | 4/4 | 18/30 |
| RandomForest | 81/86 | 3.36 | 0.913 | 22/22 | 29/30 | 4/4 | 26/30 |
| SVM | 25/86 | 5.75 | 0.418 | 7/22 | 13/30 | 0/4 | 5/30 |
| XGBoost | 86/86 | 1.92 | 0.967 | 22/22 | 30/30 | 4/4 | 30/30 |

**N8:** H6 và H7 không có lần từ chối nào trong 1.491.624 quyết định của OPA, kể cả ở các đợt BOLA. Luật cảnh báo dựa trên từ chối không có gì để báo, nên "Chỉ Zero Trust" là 0 đợt.

### 2.4 Ghi chú từng mục

**A1.** OpenStack Epoxy chạy trên một máy ảo GCP duy nhất (AIO), không phải máy chủ vật lý riêng.

**A2.** Ngoài 3 node còn 4 máy t3.micro: bastion, gateway WireGuard, security, siem. Tổng 7 máy.

**A4.** *Khác thiết kế:* Thiết kế ghi Traefik; hệ thống thật dùng Istio ingressgateway. Hình giữ tên kb1-traefik theo yêu cầu.

**A5.** *Khác thiết kế:* Trang web sau đăng nhập không chụp được vì bản BFF đang chạy không có cầu nối đăng nhập. Hình chụp đúng những gì người dùng thấy, không đặt sẵn trạng thái nào trong trình duyệt.

**B2.** **Đụng tới YC7.** `crapi.post` ở AWS có `author.email` (16 email khác nhau); Redis ở AWS giữ email, vai trò và cả access token, refresh token của phiên. Báo cáo cần viết lại YC7: chỉ kho định danh gốc nằm ở OpenStack.

**B4.** *Khác thiết kế:* Chặng đầu là Istio ingressgateway, không phải Traefik.

**B5.** *Khác thiết kế:* Thời gian đọc từ nhật ký triển khai cũ, không đo lại.

**C2.** TTL 4 giờ nhưng SPIRE gia hạn ở khoảng nửa thời hạn.

**C3.** Chỉ một lần đọc và một lần ghi, đủ cho kiểm tra chức năng, không phải số thống kê.

**C4.** Lỗi là "connection reset", không phải hết giờ, nên đây là mTLS STRICT chứ không phải NetworkPolicy.

**C5.** Dòng không có người dùng là lời gọi giữa dịch vụ với nhau hoặc trước đăng nhập. Ở bản trước khi sửa, dòng từ chối chưa có trường lý do trong nhãn.

**D1.** Luật chính thức: crAPI — Thiết bị không có chứng chỉ hợp lệ bị từ chối ở biên. Trước khi sửa: Không có luật nào kích hoạt: kết nối hỏng ở TLS không để lại nhật ký *Khác thiết kế:* Trước khi sửa, gateway không ghi kết nối hỏng nên chỉ có bằng chứng ở phía gọi.

**D2.** Luật chính thức: crAPI — Thiết bị không có chứng chỉ hợp lệ bị từ chối ở biên. Trước khi sửa: Không có luật nào kích hoạt: kết nối hỏng ở TLS không để lại nhật ký *Khác thiết kế:* Trước khi sửa, gateway không ghi kết nối hỏng nên chỉ có bằng chứng ở phía gọi.

**D3.** Luật chính thức: crAPI — Thiết bị không đạt trạng thái an toàn, bị từ chối nhiều lần. Trước khi sửa: Luật kích hoạt: `Tru cot Thiet bi - bi tu choi lap lai` (luật tạm). Luật có sẵn: không kích hoạt. Nơi quyết định là **BFF**, OPA không ghi các lần từ chối này.

**D4.** Luật chính thức: crAPI — Gọi thẳng thao tác nhạy cảm khi chưa xác thực tăng cường. Trước khi sửa: Luật kích hoạt: `Tru cot Danh tinh - bi tu choi lap lai` (luật tạm). Luật có sẵn: không kích hoạt (repo không có luật nào cho D4). Nơi quyết định là **BFF**, OPA không ghi các lần từ chối này.

**D5a.** Luật chính thức: crAPI — Lateral Movement (service→service ngoài service_acl). Trước khi sửa: Luật kích hoạt: `Tru cot Mang - goi ngoai do thi dich vu` (luật tạm). Luật có sẵn: `Lateral Movement` không kích hoạt (nhãn hỏng). Nơi chặn là **OPA (HTTP 403)**, không phải NetworkPolicy: NetworkPolicy lúc đó hở do lỗi kube-router. Đợt 7 và 8 lúc đo chỉ thấy 9 và 1 dòng vì nhật ký vào Loki trễ; đọc lại thấy đủ 10 và 10.

**D5b.** Luật chính thức: crAPI — Lateral Movement (service→service ngoài service_acl). Trước khi sửa: Luật kích hoạt: `Tru cot Mang - goi ngoai do thi dich vu` (luật tạm). Luật có sẵn: `Lateral Movement` không kích hoạt (nhãn hỏng). 4 đợt không có cảnh báo mới đều chạy 267–298 giây sau đợt D5a của cùng dịch vụ, khi cảnh báo trước chưa tắt. Đây là lỗi giãn cách của phép đo.

**D6.** Luật chính thức: crAPI — BFLA: user thường gọi endpoint admin/management. Trước khi sửa: Luật kích hoạt: `Tru cot Ung dung - BFLA lap lai` (luật tạm). Luật có sẵn: `BFLA` đã bật sẵn từ 06:00:30 UTC tới 06:50:30 do lưu lượng nền, trước đợt D6 đầu tiên (06:20:52). Đó là một cảnh báo chung, không ghi người dùng, nên không tính là phát hiện D6. Nơi quyết định là **BFF**, OPA không ghi các lần từ chối này.

**D8.** 26 lần khớp của BFLA đều là luật 911100 (phương thức HTTP không được phép), không phải nhận ra BFLA. Trước khi sửa, BFF là nơi từ chối nên số "PDP từ chối" trong nhật ký OPA là 0. *Khác thiết kế:* Có 183/200 yêu cầu hợp lệ tìm được dòng nhật ký WAF; mẫu số là 183.

**E1.** Phần tăng thêm là hiệu của hai trung vị, đo trên một chặng gọi.

**E2.** *Khác thiết kế:* Cổng vào là Istio ingressgateway thay cho Traefik. Các mức 100, 200, 400 chạm điều kiện dừng ngay trong giai đoạn khởi động nên không có p50, p95, p99 đo đúng cách; số liệu lấy từ nhật ký của khoảng 37 giây đó. Thêm ba mức 60, 75, 90 để tìm ngưỡng.

**F0.** Bốn luật tạm `eval-*` đã gỡ lúc 04:02 UTC ngày 24/12. Từ đó cảnh báo đến từ luật chính thức của bản vá 0012: device-rejected-edge, pillar-device-posture, pillar-identity-stepup, bfla-crapi-admin-endpoint, lateral-movement-crapi, access-denied-opa-crapi. Ngưỡng vẫn là hơn 5 lần trong 5 phút, riêng di chuyển ngang báo ngay từ lần đầu.

**F1.** Phần thiếu nằm ở 05:59–08:59 UTC, gồm sự cố Loki chạm giới hạn 10.000 luồng (khoảng 06:20–07:12 UTC) do nhãn log bùng nổ. OpenStack có Promtail riêng và nhật ký về Loki ở AWS. Số đợt D7 bị loại vì thiếu nhật ký: 0/20.

**F2.** *Khác thiết kế:* Trụ cột Dữ liệu (BOLA) dùng mô hình chấm theo lô, không có luật Grafana.

**F4.** *Khác thiết kế:* Thư gói bằng chứng không ghi chủ thể; thư của Grafana thì có.

**G1.** *Khác thiết kế:* Dòng Dữ liệu chấm theo lô, đo ngày 23/12 trước khi sửa hạ tầng (bản sửa không đổi cách xử lý yêu cầu được cho phép).

**G2.** *Khác thiết kế:* Cách phát hiện bằng mô hình chạy theo lô nên không có thời gian tới thư; con số là khi cửa sổ 5 phút đầu tiên vượt ngưỡng kết thúc, chưa gồm thời gian chờ chạy lô.

**G3.** Tính lại trên dữ liệu cũ: 94,0 giờ hợp lệ của H6 và H7 không có lần từ chối nào, nên 0 cảnh báo giả ở đó không nói lên nhiều. Khoảng gián đoạn: 2026-12-25T17:33:00+07:00 tới 2026-12-25T17:41:00+07:00 (bộ ghi cảnh báo ngừng)

**K1.** Bật lại xong, nhật ký chạy bình thường: cửa sổ bật cuối cùng có đủ 7.502 dòng WAF. Nhưng nhật ký sinh ra trong lúc tắt Promtail không được gửi bù đủ. Số dòng WAF trong ba cửa sổ tắt là 6.287, 1.209, 7.501, còn khi bật là 7.489, 7.488, 7.502. Số quyết định OPA khi tắt là 8.319, 7.833, 4.626, còn khi bật là 22.751, 22.784, 22.811.

**K2.** Máy đo: Intel(R) Xeon(R) CPU @ 2.80GHz, 1 luồng trong 8 vCPU, là máy quản trị nằm ngoài hai cụm và cũng chạy các máy ảo OpenStack.

**K3.** Ở mức 1 MailHog nhận thêm 1 thư của luật kiểm tra sức khỏe, không phải thư của phép thử.

**L2.** Keycloak, SPIRE Server, istiod, Vault, Loki, BFF, WAF, ingressgateway đều chỉ có 1 bản sao, là điểm hỏng đơn.

**L4.** *Khác thiết kế:* 30 ngày là phép nhân từ một ngày đo thật. OpenStack chạy trên máy GCP, không có quyền đọc hoá đơn nên KHONG_DO_DUOC.

**M2.** Khai báo khớp nhau không có nghĩa là được thực thi: kube-router bỏ qua phần địa chỉ khi một policy có cả hai chiều. Đã sửa ở mục 4 (sau khi sửa 22/22 và 0/12). Ô A2-03 của ma trận trước khi sửa đo bằng pod có sidecar nên có thể đọc nhầm; 7 ô sai còn lại không bị ảnh hưởng, vậy chắc chắn có ít nhất 7 ô hở.

**M3.** YC11 ghi là "Vault đã ký, bản trên đĩa chờ xóa", chưa đạt cho tới khi người dùng tự cất bản ngoại tuyến và xoá. Không có khoá mở Vault hay root token nào trong lịch sử git.

**M4.** *Khác thiết kế:* Chỉ đọc cấu hình, chưa thử tắt OPA thật.

## 3. Khác với mô tả trong báo cáo

| Câu hỏi | Trả lời |
|---|---|
| Cổng vào | **Istio ingressgateway**, không phải Traefik |
| Promtail ở OpenStack | Có, 3 pod, gửi về Loki ở AWS |
| SPIRE Server | Hai, mỗi cụm một. Tin nhau vì dùng chung một CA gốc trên đĩa, không phải liên kết (federation) |
| Bản sao OPA | 3 mỗi cụm |
| Thời hạn | Access token 300 giây, chứng chỉ dịch vụ 4 giờ, chứng chỉ thiết bị 7 ngày, Loki 720 giờ: **đúng cả bốn** |
| Kết luận sở hữu của BFF khi gán nhãn dự phòng | Không dùng để gán nhãn. Nhãn tấn công lấy từ sổ yêu cầu của bộ điều khiển tấn công (`verified_label`), xem `ml/uop_v8.py:21` |
| Dịch vụ chấm điểm | **Theo lô** trên máy quản trị, không chạy liên tục trong cụm |
| Nơi quyết định (trước khi sửa) | BFF chặn thiết bị, step-up và BFLA trước; OPA không ghi các lần đó |
| NetworkPolicy (trước khi sửa) | Khai báo đúng nhưng thực thi hở: 14/22 ô đúng |
| Nơi quyết định (sau khi sửa) | OPA quyết định cả thiết bị, step-up và BFLA; decision log ghi đủ |
| NetworkPolicy (sau khi sửa) | 22/22 ô đúng; NodePort vào Postgres 0/12 đường lọt |
| YC9 | Không đạt hoàn toàn, xem K1 |

## 4. Sự cố trong đợt đánh giá

| Giờ (UTC) | Việc xảy ra | Ảnh hưởng | Cách xử lý |
|---|---|---|---|
| 23/12, 06:20–07:12 | Loki chạm giới hạn 10.000 luồng do nhãn log bùng nổ | F1 còn 99,14% dòng ghép được trong cả khoảng đo; từ 08:59 là 100%. Không đợt D7 nào bị loại | Sửa nhãn ở bước 4.1 |
| 23/12, 16:12–16:36 | Loki mất 30/14.072 dòng quyết định khi khởi động lại (đoạn WAL hỏng) | Không số đo nào dùng khoảng này | Người dùng chấp nhận; không khởi động lại Loki nữa |
| 24/12, 06:39:20–06:40:21 | Cập nhật tự động của Ubuntu trên máy quản trị khởi động lại các container OpenStack, AWS mất đường sang OpenStack | Không đợt đo nào nằm trong khoảng này | Không tắt cập nhật; loại khoảng hỏng nếu lặp lại |
| 24/12, 08:41–08:59 | Phép YC9 tắt Promtail ở 50 yêu cầu/giây, một phần nhật ký mất hẳn vì file bị xoay | Không ảnh hưởng số đo độ trễ | Ghi là hạn chế, xem K1 |
| 24/12, 18:41:36 | MailHog hết 192 MiB bộ nhớ, tự chạy lại sau 1 giây, mất các thư cũ | Không ảnh hưởng số đo: G3 đếm theo trạng thái luật; thư của D, G2, F4, K3 đã ghi lại từ trước | Không đổi cấu hình trong khối 4 |
| 25/12, 10:33:34–10:36:24 | Mọi đường hầm `kubectl port-forward` trên máy quản trị cùng bị dừng, chưa rõ nguyên nhân; hai cụm vẫn chạy | Lưu lượng dừng khoảng 2 phút 20 giây và bộ ghi không đọc được Grafana; loại 10:33–10:41 khỏi G3 | Bộ canh dựng lại đường hầm, chạy bù 8 phút (`evidence/SUCO/dut-duong-ham-25-12.txt`) |

## 5. Hạn chế còn lại của hệ thống

- Thư gói bằng chứng của incident-analyzer không ghi chủ thể. Thư của Grafana thì có.
- Mọi pod trong `crapi` ở AWS vẫn mở được kết nối tới NodePort 30432 của Postgres (`postgres-ket-noi-moi-sau-45.txt`).
- Nhật ký WAF (`waf-audit`) vẫn ghi **cookie phiên còn nguyên chữ ký** cho các yêu cầu bị từ chối hoặc lỗi, ví dụ 59 dòng trong 10 phút 06:40–06:50 UTC ngày 24/12. Bản vá 0003 chỉ che nhật ký của OPA. Ai đọc được Loki vẫn có thể dùng lại các phiên đó tới khi hết hạn 6 giờ (`cookie-trong-log.txt`).
- `source_ip` luôn là 127.0.0.1 vì mọi lưu lượng vào qua port-forward.
- Khoá ký JWT nội bộ của crAPI là khoá đi kèm mã nguồn crAPI và nằm trong kho mã (`../M3/phan-loai-24-12.md`).
- Mất 30 trong 14.072 dòng quyết định, đều từ 16:12 tới 16:36 UTC ngày 23/12, khi Loki khởi động lại ở bước 4.1. Không dùng khoảng này cho số đo nào.
- Promtail ngừng vài phút lúc tải cao thì mất nhật ký của khoảng đó, vì kubelet xoay file ở 10 MiB (`evidence/K1/sau-yc9.json`).
- BFF chỉ có 1 bản sao và 0,3 nhân CPU nên cả hệ thống chỉ giữ được khoảng 60 yêu cầu/giây.
- Hai cụm dùng chung một CA gốc, không phải liên kết SPIRE. Keycloak, SPIRE Server, Vault, Loki, BFF, WAF đều chỉ có 1 bản sao.
- Bản BFF đang chạy chưa nối đăng nhập Keycloak sang trang web crAPI: API của phiên dùng được, nhưng trang web vẫn hiện ô đăng nhập riêng (A5).
- MailHog ở AWS chỉ có 192 MiB và giữ thư trong bộ nhớ, nên chạy lâu thì hết bộ nhớ và mất thư cũ.

## 6. Mục không đo được hoặc mới đo một phần

| Mã | Trạng thái | Phần thiếu | Cần gì để đo |
|---|---|---|---|
| A5 | DO_MOT_PHAN | Các dịch vụ crAPI trên hai cụm đều sẵn sàng. Sau khi đăng nhập Keycloak, 4/4 lời gọi API của phiên đổi từ 401 sang 200, nhưng trang web crAPI vẫn hiện ô đăng nhập riêng: bản BFF đang chạy chưa có cầu nối đăng nhập cho trang web | Đưa bản BFF có cầu nối đăng nhập (đã có trong kho mã, commit `0fc31629`) lên cụm rồi chụp lại. Chưa làm vì cấu hình đã đóng băng. |
| B5 | DO_MOT_PHAN | Lần triển khai lại 21/12 mất khoảng 88 phút, 1 lần phải chạy tiếp bằng tay. `terraform plan`: chỉ lệch địa chỉ IP công khai của gateway | Dựng lại từ đầu bằng Terraform, việc này bị cấm trong đợt đánh giá. |
| D8 | DO_MOT_PHAN | Chèn mã 50/50 khớp CRS; chưa OTP và BOLA 0/50; BFLA 26/50. Sau khi sửa OPA từ chối chưa OTP 50/50, BFLA 50/50 (trước: 0/50, do BFF chặn trước) | Di chuyển ngang không đi qua WAF nên không so được với CRS. |
| L4 | DO_MOT_PHAN | AWS 11,48 USD một ngày khi chạy đủ 24 giờ (17/12), tương đương khoảng 344 USD cho 30 ngày | Quyền đọc hóa đơn GCP cho phần OpenStack. |
| M3 | DO_MOT_PHAN | gitleaks báo 103 chỗ trong 13 commit: 85 là mã băm SHA-256, 14 là mẫu trong tài liệu môn học cũ, 3 là mã cặp khoá AWS (không phải khoá bí mật), 1 là chữ thường. Khoá ký JWT nội bộ của crAPI nằm trong kho mã và đang dùng. Vault đã ký được chứng chỉ thiết bị; bản khoá trên đĩa chờ xoá | Người dùng cất bản ngoại tuyến của `device-ca.key` rồi xóa bản trên đĩa. |
| N6 | DO_MOT_PHAN | Đã có SHAP cho mô hình chính. Phép thêm dần từng nhóm đặc trưng chỉ có bản so nhóm hoạt động với toàn bộ | Chạy lại phép thêm dần từng nhóm đặc trưng, tức là huấn luyện lại, việc này bị cấm. |

## 7. Cần bạn quyết định

1. **Ngưỡng 5 lần trong 5 phút (F0):** chấp nhận là giả định, hay chọn lại từ số liệu G3 cho lần đánh giá sau.
2. **YC7:** viết lại, vì MongoDB và Redis ở AWS có email và token phiên (B2).
3. **YC9:** viết lại theo số đo, hoặc bỏ chữ "không ảnh hưởng".
4. **YC11:** cất bản ngoại tuyến của `device-ca.key`, rồi tự xóa bản trên đĩa.
5. **Khóa ký JWT của crAPI (M3):** nằm trong kho mã và đang dùng. Đổi khóa hay ghi là hạn chế.
6. **Tên các đợt thu 1–5 (N1).**
7. **Bảy máy AWS:** giữ hay hủy. Đợt bổ sung B1 còn cần chúng tới chiều 26/12.
8. **Token GitHub** trong `~/.gh-cred-tmp`: cần thu hồi.
