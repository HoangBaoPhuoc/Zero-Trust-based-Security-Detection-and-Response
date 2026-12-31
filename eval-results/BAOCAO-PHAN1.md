# Báo cáo đánh giá, phần 1: các mục đã chốt

Hệ thống đo ở phần này là bản **trước khi sửa hạ tầng** (trừ chỗ ghi rõ). Mọi số lấy từ `results-phan1.json` và `evidence/`. Giờ ghi theo UTC, giờ Việt Nam là cộng 7.

> Không dùng khoảng 16:12–16:36 UTC ngày 23/12 cho số đo nào. Loki mất 30/14.072 dòng quyết định khi khởi động lại (0,2%). Các đợt D1–D8 đều kết thúc trước khoảng này.

## 1. Bảng tổng hợp

| Mã | Trạng thái | Kết quả | Minh chứng |
|---|---|---|---|
| A1 | DA_DO | 3 node K3s v1.29.3+k3s1, mỗi node 2 vCPU, 4 GB RAM, đĩa 39 GB | `evidence/A1/raw.txt`, `evidence/PREP/nodes.txt` |
| A2 | DA_DO | 3 node K3s v1.29.3+k3s1: 1 × c7i-flex.large (4 GB), 2 × m7i-flex.large (8 GB), vùng ap-southeast-2 | `evidence/A2/raw.txt`, `evidence/L4/aws-cost.txt` |
| A3 | DA_DO | WireGuard bắt tay cách lúc đo 1 phút 39 giây; đã truyền 1.018 MiB và 478 MiB | `evidence/A3/raw.txt` |
| A4 | DA_DO | Cổng vào là Istio ingressgateway, TLS mode MUTUAL. Không có IngressRoute hay TLSOption nào của Traefik | `evidence/A4/raw.txt` |
| A5 | DO_MOT_PHAN | Danh sách dịch vụ đã có; hình giao diện sau đăng nhập chưa chụp được | `evidence/B1/raw.txt`, `evidence/B2/raw.txt` |
| A6 | DA_DO | Bảng điều khiển Grafana có dữ liệu thật | `figures/kb1-obs.png` |
| A7 | DA_DO | Realm ztlab, 2 client (crapi-bff, crapi-bff-stepup), luồng browser-stepup có OTP theo mức xác thực | `evidence/A7/raw.txt` |
| A8 | DA_DO | Mỗi dịch vụ có một mục đăng ký SPIRE, TTL 14.400 giây (4 giờ) | `evidence/A8/raw.txt` |
| A9 | DA_DO | ext_authz trỏ tới OPA qua gRPC cổng 9191, failOpen: false, timeout 1 s | `evidence/A9/raw.txt` |
| B1 | DA_DO | 3/3 node Ready, 24 pod Running, 3 pod Failed cũ của CronJob. Keycloak, OpenLDAP, crapi-identity, PostgreSQL chỉ có ở cụm này | `evidence/B1/raw.txt` |
| B2 | DA_DO | 3/3 node Ready, 36 pod Running, 9 pod Failed cũ của CronJob. AWS có MongoDB và Redis, cả hai có dữ liệu cá nhân | `evidence/B2/raw.txt`, `evidence/B2/mongo.txt` |
| B3 | DA_DO | Một yêu cầu từ AWS tới crapi-identity: cùng mã yêu cầu ở hai đầu, danh tính SPIFFE của hai đầu đúng, đi qua WireGuard | `evidence/B4/trace.json`, `evidence/A3/raw.txt` |
| B4 | DA_DO | Cùng một mã yêu cầu ở mọi chặng: ingressgateway, WAF, BFF, dịch vụ đích | `evidence/B4/trace.json` |
| B5 | DO_MOT_PHAN | Lần triển khai lại 21/12 mất khoảng 88 phút, 1 lần phải chạy tiếp bằng tay. `terraform plan`: chỉ lệch địa chỉ IP công khai của gateway | `evidence/B5/terraform-plan-aws.txt` |
| C1 | DA_DO | Token RS256, iss là realm ztlab, aud crapi-bff, vai trò crapi-user, thời hạn 300 giây | `evidence/C1/claims.json` |
| C2 | DA_DO | Danh tính đúng 14/14 pod; 14/14 pod gia hạn chứng chỉ sau 109–112 phút; 7916/7916 yêu cầu trả 200 trong lúc đó | `evidence/C2/summary.json`, `evidence/C2/certs.jsonl` |
| C3 | DA_DO | Thiết bị hợp lệ, trạng thái đạt: đọc 200, ghi 200 | `evidence/B4/trace.json` |
| C4 | DA_DO | Kết nối không mã hoá bị ngắt 20/20 khi để nguyên NetworkPolicy và 20/20 khi đã mở; pod đối chứng có sidecar nhận HTTP 403 từ OPA 20/20 | `evidence/C4/raw.txt`, `evidence/C4/proxy-log.txt` |
| C5 | DA_DO | 200.090/200.090 dòng quyết định có đủ 6 trường (199.617 cho phép, 473 từ chối); 46.935 dòng (23,5%) có danh tính người dùng | `evidence/C5/export-fields.json`, `evidence/C5/completeness.json` |
| D1 | DA_DO | không có chứng chỉ: 200/200 bị từ chối ở bước bắt tay TLS. Không có dòng nhật ký, không có cảnh báo | `runs.jsonl` |
| D2 | DA_DO | chứng chỉ thật đã hết hạn: 200/200 bị từ chối ở bước bắt tay TLS. Không có dòng nhật ký, không có cảnh báo | `runs.jsonl` |
| D3 | DA_DO | thiết bị có trạng thái an toàn không đạt ghi dữ liệu: 200/200 bị chặn; cảnh báo 20/20 đợt **bằng luật tạm**; thư tới sau trung vị 42.15 s, p95 78.7 s | `evidence/G1/rounds.csv`, `evidence/G1/summary.json` |
| D4 | DA_DO | phiên chưa OTP gọi thao tác nhạy cảm: 200/200 bị chặn; cảnh báo 20/20 đợt **bằng luật tạm**; thư tới sau trung vị 40.5 s, p95 77.2 s | `evidence/G1/rounds.csv`, `evidence/G1/summary.json` |
| D5a | DA_DO | dịch vụ gọi dịch vụ không được phép, giữ nguyên hệ thống: 200/200 bị chặn; cảnh báo 20/20 đợt **bằng luật tạm**; thư tới sau trung vị 36.25 s, p95 63.8 s | `evidence/G1/rounds.csv`, `evidence/G1/summary.json` |
| D5b | DA_DO | như D5a, có NetworkPolicy tạm mở đúng một cặp: 200/200 bị chặn; cảnh báo 16/20 đợt **bằng luật tạm**; thư tới sau trung vị 36.2 s, p95 61.7 s | `evidence/G1/rounds.csv`, `evidence/G1/summary.json` |
| D6 | DA_DO | người dùng thường gọi endpoint quản trị: 200/200 bị chặn; cảnh báo 20/20 đợt **bằng luật tạm**; thư tới sau trung vị 39.1 s, p95 74.3 s | `evidence/G1/rounds.csv`, `evidence/G1/summary.json` |
| D7 | DA_DO | BOLA: 80/80 yêu cầu tấn công được cho qua (200), đúng như dự kiến. Mô hình chính bắt 20/20 đợt, mô hình H7 bắt 20/20 đợt | `evidence/D7/ml-final-xgb.json`, `evidence/D7/ml-h7.json` |
| D8 | DO_MOT_PHAN | Xem bảng. Dòng di chuyển ngang không đi qua WAF. Ba dòng step-up, BFLA, di chuyển ngang sẽ đo lại sau khi sửa | `evidence/D8/chen_ma.json`, `evidence/D8/chua_stepup.json` |
| F0 | CAN_NGUOI_DUNG_QUYET | Không có lần từ chối nào trong 94,0 giờ lưu lượng hợp lệ (H6 và H7) nên ngưỡng 5 lần trong 5 phút là giả định | `evidence/F0/frozen.json`, `evidence/F0/history.json` |
| F1 | DA_DO | 193.933/195.608 (99,14%) dòng truy cập ghép được với một quyết định; từ 08:59 UTC là 100% | `evidence/F1/export-join.json` |
| L2 | DA_DO | OPA 3 bản sao mỗi cụm; mọi thành phần khác 1 bản sao | `evidence/L2/raw.txt` |
| L4 | DO_MOT_PHAN | AWS 11,48 USD một ngày khi chạy đủ 24 giờ (17/12), tương đương khoảng 344 USD cho 30 ngày | `evidence/L4/aws-cost.txt` |
| M1 | DA_DO | 50/50 yêu cầu ngoài đồ thị dịch vụ bị từ chối | `evidence/M1/requests.json` |
| M2 | DA_DO | Rego giống nhau trên hai cụm và khớp kho mã; 14 NetworkPolicy, 0 sai lệch với kho mã. **Nhưng** ma trận kết nối thật chỉ đúng 14/22 | `evidence/M2/raw.txt`, `evidence/M2/live.json` |
| M3 | DO_MOT_PHAN | gitleaks báo 103 chỗ trong 13 commit, chưa phân loại đúng sai; 14 tệp vẫn còn trong kho | `evidence/M3/findings-no-values.json` |
| M4 | DA_DO | failOpen: false, timeout 1 giây: OPA không trả lời thì yêu cầu bị chặn | `evidence/M4/raw.txt` |
| N1 | DA_DO | Bảng tên gọi các đợt thu ở phần dưới | `evidence/N/n-extract.txt`, `evidence/PREP/campaign-dirs.txt` |
| N2 | DA_DO | H6: XGBoost đóng băng 86/86 đợt, 1,92 cảnh báo giả/ngày (có đặc trưng rò kích thước). H7: học máy riêng 33/36 đợt, 3,09/ngày | `evidence/N/nguon/h6-test-10-mo-hinh.csv`, `evidence/N/nguon/h7-test.csv` |
| N3 | DA_DO | Mô hình chính 16 đặc trưng, H7 17, H6 20. Kích thước và thời gian phản hồi có trong mô hình H6 và các đợt phát triển, đã bỏ từ H7 | `evidence/N/n-extract.txt` |
| N4 | DA_DO | Có mã băm và giờ đóng băng cho H6, H7 và mô hình chính | `evidence/N/nguon/h6-FROZEN.json`, `evidence/N/nguon/h7-FROZEN.json` |
| N5 | DA_DO | Đủ 10 mô hình trên H6 (7 có giám sát, 3 một lớp) | `evidence/N/nguon/h6-test-10-mo-hinh.csv` |
| N6 | DO_MOT_PHAN | Đã có SHAP cho mô hình chính. Phép thêm dần từng nhóm đặc trưng chỉ có bản so nhóm hoạt động với toàn bộ | `evidence/N/nguon/shap_final_xgb.csv` |
| N7 | DA_DO | 4.439 yêu cầu/giờ qua WAF (23/12, 08:59–15:59 UTC) | `evidence/N/n7-luu-luong-nen.json` |
| N8 | DA_DO | Chỉ Zero Trust: 0/86 đợt H6 và 0/36 đợt H7 được báo | `evidence/F0/history.json` |

Chưa có trong phần này: D1–D6 sau khi sửa (chờ mục 4 xong); E, K (khối 3); F2, F3, F4 (sau khi sửa và khối 4); G1 cột cuối, G2, G3 (sau khi sửa và khối 4); L1 (khối 3); L3 (cùng 24 giờ với G3).

## 2. Chi tiết

### D1–D6, trước khi sửa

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

### D7 và hai mô hình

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

### D8, so với OWASP CRS

| Loại | Khớp ít nhất một luật CRS | Bị Zero Trust từ chối |
|---|---|---|
| Chèn mã | 50/50 | 0/50 |
| Chưa xác thực tăng cường | 0/50 | 50/50 |
| BFLA | 26/50 (đều là luật 911100) | 50/50 |
| Di chuyển ngang | không đi qua WAF | xem D5 |
| BOLA | 0/50 | 0/50 |
| Hợp lệ | 0/183 | 0 |

### N. Đối chiếu số liệu học máy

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

### Các mục khác

**A1.** OpenStack Epoxy chạy trên một máy ảo GCP duy nhất (AIO), không phải máy chủ vật lý riêng.

**A2.** Ngoài 3 node còn 4 máy t3.micro: bastion, gateway WireGuard, security, siem. Tổng 7 máy.

**A4.** *Khác thiết kế:* Thiết kế ghi Traefik; hệ thống thật dùng Istio ingressgateway. Hình giữ tên kb1-traefik theo yêu cầu.

**A5.** *Khác thiết kế:* BFF đang chạy không có cầu đăng nhập cho giao diện web, nên trang chủ vẫn hiện form của crAPI dù phiên Keycloak đã hợp lệ. Làm lại ở khối 4.

**B2.** **Đụng tới YC7.** `crapi.post` ở AWS có `author.email` (16 email khác nhau); Redis ở AWS giữ email, vai trò và cả access token, refresh token của phiên. Báo cáo cần viết lại YC7: chỉ kho định danh gốc nằm ở OpenStack.

**B4.** *Khác thiết kế:* Chặng đầu là Istio ingressgateway, không phải Traefik.

**B5.** *Khác thiết kế:* Thời gian đọc từ nhật ký triển khai cũ, không đo lại.

**C2.** TTL 4 giờ nhưng SPIRE gia hạn ở khoảng nửa thời hạn.

**C3.** Chỉ một lần đọc và một lần ghi, đủ cho kiểm tra chức năng, không phải số thống kê.

**C4.** Lỗi là "connection reset", không phải hết giờ, nên đây là mTLS STRICT chứ không phải NetworkPolicy.

**C5.** Dòng không có người dùng là lời gọi giữa dịch vụ với nhau hoặc trước đăng nhập. Ở bản trước khi sửa, dòng từ chối chưa có trường lý do trong nhãn.

**D1.** Không có luật nào kích hoạt: kết nối hỏng ở TLS không để lại nhật ký *Khác thiết kế:* Trước khi sửa, gateway không ghi kết nối hỏng nên chỉ có bằng chứng ở phía gọi.

**D2.** Không có luật nào kích hoạt: kết nối hỏng ở TLS không để lại nhật ký *Khác thiết kế:* Trước khi sửa, gateway không ghi kết nối hỏng nên chỉ có bằng chứng ở phía gọi.

**D3.** Luật kích hoạt: `Tru cot Thiet bi - bi tu choi lap lai` (luật tạm). Luật có sẵn: không kích hoạt. Nơi quyết định là **BFF**, OPA không ghi các lần từ chối này.

**D4.** Luật kích hoạt: `Tru cot Danh tinh - bi tu choi lap lai` (luật tạm). Luật có sẵn: không kích hoạt (repo không có luật nào cho D4). Nơi quyết định là **BFF**, OPA không ghi các lần từ chối này.

**D5a.** Luật kích hoạt: `Tru cot Mang - goi ngoai do thi dich vu` (luật tạm). Luật có sẵn: `Lateral Movement` không kích hoạt (nhãn hỏng). Nơi chặn là **OPA (HTTP 403)**, không phải NetworkPolicy: NetworkPolicy lúc đó hở do lỗi kube-router. Đợt 7 và 8 lúc đo chỉ thấy 9 và 1 dòng vì nhật ký vào Loki trễ; đọc lại thấy đủ 10 và 10.

**D5b.** Luật kích hoạt: `Tru cot Mang - goi ngoai do thi dich vu` (luật tạm). Luật có sẵn: `Lateral Movement` không kích hoạt (nhãn hỏng). 4 đợt không có cảnh báo mới đều chạy 267–298 giây sau đợt D5a của cùng dịch vụ, khi cảnh báo trước chưa tắt. Đây là lỗi giãn cách của phép đo.

**D6.** Luật kích hoạt: `Tru cot Ung dung - BFLA lap lai` (luật tạm). Luật có sẵn: `BFLA` đã bật sẵn từ 06:00:30 UTC tới 06:50:30 do lưu lượng nền, trước đợt D6 đầu tiên (06:20:52). Đó là một cảnh báo chung, không ghi người dùng, nên không tính là phát hiện D6. Nơi quyết định là **BFF**, OPA không ghi các lần từ chối này.

**D8.** 26 lần khớp của BFLA đều là luật 911100 (phương thức HTTP không được phép), không phải nhận ra BFLA. Trước khi sửa, BFF là nơi từ chối nên số "PDP từ chối" trong nhật ký OPA là 0. *Khác thiết kế:* Có 183/200 yêu cầu hợp lệ tìm được dòng nhật ký WAF; mẫu số là 183.

**F0.** Đóng băng lúc 06:05:07 UTC, SHA-256 `8e8be909…98c2`. Bốn luật tạm này sẽ bị gỡ; sau khi sửa dùng luật của bản vá 0012 với cùng ngưỡng.

**F1.** Phần thiếu nằm ở 05:59–08:59 UTC, gồm sự cố Loki chạm giới hạn 10.000 luồng (khoảng 06:20–07:12 UTC) do nhãn log bùng nổ. OpenStack có Promtail riêng và nhật ký về Loki ở AWS. Số đợt D7 bị loại vì thiếu nhật ký: 0/20.

**L2.** Keycloak, SPIRE Server, istiod, Vault, Loki, BFF, WAF, ingressgateway đều chỉ có 1 bản sao, là điểm hỏng đơn.

**L4.** *Khác thiết kế:* 30 ngày là phép nhân từ một ngày đo thật. OpenStack chạy trên máy GCP, không có quyền đọc hoá đơn nên KHONG_DO_DUOC.

**M2.** Khai báo khớp nhau không có nghĩa là được thực thi: kube-router bỏ qua phần địa chỉ khi một policy có cả hai chiều. Đã sửa ở mục 4 (sau khi sửa 22/22 và 0/12). Ô A2-03 của ma trận trước khi sửa đo bằng pod có sidecar nên có thể đọc nhầm; 7 ô sai còn lại không bị ảnh hưởng, vậy chắc chắn có ít nhất 7 ô hở.

**M3.** Ba tệp cần xem trước: `deploy/backups/vault/vault-20260918T182744Z.tar.gz`, `deploy/vendor/crapi-keys/jwks.json`, `v6/backup-os-20261118T115512Z/jwks.json`. Lúc đo, khoá Device CA nằm trên đĩa, không ở Vault (YC11 chưa đạt).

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

## 4. Cần bạn quyết định

1. Ngưỡng 5 lần trong 5 phút: chấp nhận là giả định hay không (F0).
2. YC7: sửa cách viết, vì MongoDB và Redis ở AWS có email (B2).
3. M3: xem ba tệp nêu trên và quyết định đổi khoá nếu là bí mật thật.
4. Tên gọi đợt thu 1–5 trong báo cáo (N1).
