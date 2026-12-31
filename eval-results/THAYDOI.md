# THAYDOI

## A. Trong đợt đánh giá (trước khi sửa hạ tầng)
| Thay đổi | Trạng thái |
|---|---|
| Grafana: nhóm luật `eval-refusals` (eval-device, eval-identity, eval-app, eval-network) | đang có, thêm qua API |
| `docs/GENERATED-SERVICE-GRAPH.md` bị bài test ghi lại (+1 dòng) | đã trả về như cũ |
| Pod và NetworkPolicy `eval-tmp-c4`, NetworkPolicy `eval-tmp-d5` (mỗi đợt) | đã xóa, đã kiểm không còn |
| Dữ liệu ứng dụng: bài viết cộng đồng, đơn hàng bị từ chối, báo cáo thợ do các bài đo tạo | còn trong CSDL lab |

## B. Chuẩn bị sửa hạ tầng (23/12/2026, chưa đổi gì trên cụm)
- Nhánh `fix/zt-enforcement` ở worktree `~/zt-fix-20261223/repo`; 8 bản vá ghép không xung đột. Có thêm một commit ghi lại các sửa cục bộ vốn đã chạy trên cụm.
- Test: trước vá 419 đạt, 1 hỏng; sau vá 425 đạt, 0 hỏng. OPA 1.20.1, cùng digest với cụm.
- BFF đang chạy = commit `6d5ee588`, main.py sha256 `def5e75993c4c1d32ae3c2ac9f6c1725b64916be656c4531fc946ac7ab97d339`.
- BFF mới (bản đang chạy + phần BFF của 0003), ảnh `ztlab/bff:zt-20261223`, main.py sha256 `362c17e7efe8a80723b2359b5e0efefaed276b641fb652aad71d0b9fdd14ea18`.
- incident-analyzer mới, ảnh `ztlab/incident-analyzer:zt-20261223`, main.py sha256 `c35fbb4a2b7bbc060a455724b4dc5d20aa444eda5bd16e71b0088ec5e46a68d5`.
- Khác bản vá: không áp lại DaemonSet promtail (chỉ ConfigMap), để giữ LOKI_PUSH_URL riêng của OpenStack.
- Trước khi sửa: MailHog AWS cổng 31025 từ crapi-identity bị từ chối kết nối trên cả ba node (không có NodePort). Không phải lỗi do đợt sửa.
- Nguồn NodePort đo bằng conntrack và tcpdump: crapi-identity và Keycloak thấy `10.42.0.0` (có trong danh sách); Postgres thấy `10.42.0.1` (KHÔNG có trong danh sách). Bước 4.5 giữ lại chờ quyết định.

## C. Triển khai
Xem `evidence/suahatang/timeline.tsv`.

## B2. Gói bổ sung 0009-0012 (23/12, 14:20 UTC, chưa đổi gì trên cụm)
- Ghép sạch; test lại 425 đạt, 0 hỏng. incident-analyzer build lại, main.py sha256 `74d25dda4011136dbda6a7a84b5231d12a4d6e576c39f2efaf0985903daf83c3`.
- Kiểm conntrack trên os-k3s-master: `src=` đầu tiên của 30432, 30090, 30091 đều là `192.168.101.1`; postgresdb nằm trên os-k3s-master. Đủ điều kiện làm 4.5.
- Khác thiết kế: chỉ có 5 tài khoản thường không dùng cho lưu lượng nền, nên D3, D4, D6 dùng chung 5 tài khoản (mỗi mã một luật cảnh báo riêng, không che nhau). Tạo thêm tài khoản phải sửa Keycloak nên không làm.
- Đường hầm MailHog 8026 trên máy quản trị bị treo từ khoảng 13:47 UTC, thay bằng đường hầm riêng lúc 14:39 UTC. Không ảnh hưởng dữ liệu D7.
- Máy aws_security: có tệp k6 tạm ở `~/eval-gen`, xóa sau khối 3.

## D. Dừng sau 4.1 (23/12, khoảng 16:50 UTC)
- 4.1 đã áp lúc 16:36:47 UTC, kiểm tra chung đạt.
- Khi Loki khởi động lại (16:35 UTC), một đoạn WAL bị hỏng (`loki_ingester_wal_corruptions_total{type="segment"} 1`). Ghép nhật ký truy cập với quyết định cho thấy thiếu một ít dòng quyết định, đều sau 16:12 UTC. Từ 16:36 UTC không thiếu dòng nào.
- Dữ liệu D7 (tới 16:07 UTC) không ảnh hưởng: đã xuất ra tệp trước khi khởi động lại, và số dòng trong Loki khớp với bản xuất ở các đoạn 13:59-15:59.
- Theo mục 5 của gói bổ sung thì dừng và báo người dùng. Chưa làm 4.2 trở đi.
- Bằng chứng: `evidence/suahatang/loki-mat-dong-khi-khoi-dong-lai.txt`.

## E. Dọn đĩa máy quản trị (2026-12-24T02:49:29Z)
- Cache apt, pip, npm, cache build và image Docker không dùng, journal quá 2 ngày. Trống 4223 MB -> 6114 MB. Không đụng volume, ổ ảo, bằng chứng.

## F. Triển khai tiếp theo quyết định của người dùng (24/12/2026)
Giờ từng bước ở `evidence/suahatang/timeline.tsv`. Khác bản vá:
- `tests/netpol_matrix.sh`: pod thử không gắn sidecar. Namespace `monitoring` bật istio-injection nên sidecar nhận kết nối trước, ô A2-03 bị đọc nhầm là REACHED (`evidence/suahatang/a2-03-kiem-lai-khong-sidecar.txt`).
- `scripts/check_log_compat.py`: đọc 800 dòng mỗi lần thay vì 5.000, vì Loki chỉ trả tối đa 4 MB.
- Kho mã ghi `user_gate_enforced := true`, `ZT_ENFORCE_AT=pdp` và hai ảnh `zt-20261223`, đúng trạng thái đang chạy.
- Đã gỡ 4 luật tạm `eval-refusals` lúc 04:02 UTC (bản sao: `evidence/F0/luat-tam-da-go.json`).
- 4.7: đã tạo chứng chỉ thử `eval-vault` (hạn 1 ngày) trong `deploy/vendor/device-ca/issued/`. `device-ca.key` trên đĩa CHƯA xóa.
- Hạn chế thấy khi kiểm: thư gói bằng chứng của incident-analyzer không ghi chủ thể (bản vá thêm chủ thể vào `evidence` nhưng mẫu thư không in trường này). Thư của Grafana thì có nhãn chủ thể. Không sửa thêm, chỉ ghi lại.
- Hạn chế còn lại: mọi pod trong `crapi` ở AWS vẫn mở được kết nối tới NodePort 30432 của Postgres (`evidence/suahatang/postgres-ket-noi-moi-sau-45.txt`).

## G. Ghi chú trong lúc đo lại (24/12)
- D1 đợt 4 và 5 có 11 dòng log cho 10 lần gọi. Dòng dư (04:30:07.427 và 04:38:25.818 UTC) là phép dò đường hầm của `scripts/hostwatch.sh`, lúc đó không trình chứng chỉ. Từ 05:18 UTC phép dò dùng chứng chỉ hợp lệ, không sinh dòng TLS hỏng nữa.

## H. Trước khi vào khối 3 (24/12)
- D5b tạo và gỡ 20 lần NetworkPolicy tạm `eval-tmp-d5` (nhãn `eval=true`) trong `crapi` ở AWS. Đã gỡ hết, đối chiếu ở `evidence/he-thong-cuoi.txt`.
- D8 đo lại đúng hai dòng bị ảnh hưởng bởi bản sửa: chưa OTP và BFLA (`evidence/D8-sau/`).
- Đã dừng lưu lượng nền của khối 1 và 2 (`ev-bg`, `ev-hb`) trước khi đo tải.
- Log từ 04:00 tới 06:55 UTC đã xuất ra `runs-raw/logs-sau-sua/` trên máy quản trị (không nằm trong zip) để phòng mất.
- **Gián đoạn ngoài ý muốn, 06:39:20–06:40:21 UTC ngày 24/12:** bản cập nhật bảo mật tự động của Ubuntu (`unattended-upgrade`, nâng libc6) trên máy quản trị đã khởi động lại toàn bộ container OpenStack, gồm Neutron và Open vSwitch. Khoảng một phút đó AWS không gọi được sang OpenStack. Không pod nào khởi động lại, không đợt đo nào nằm trong khoảng này (`evidence/SUCO/cap-nhat-tu-dong-24-12.txt`). Lần cập nhật kế tiếp khoảng 06:44 UTC ngày 25/12 sẽ rơi vào giữa khối 4. Không tắt cập nhật tự động; nếu lại gián đoạn thì loại khoảng đó và chạy bù.
- **Phát hiện thêm, chưa sửa:** `waf-audit` vẫn ghi cookie phiên còn chữ ký cho yêu cầu bị từ chối hoặc lỗi (`evidence/suahatang/cookie-trong-log.txt`). Bản vá 0003 không bao gồm nhật ký này, nên chỉ ghi là hạn chế.
- Lần chạy đầu của E2 (07:23–07:25 UTC) dừng vì lỗi ghi sổ trong script đánh giá, sau khi đã đo xong mức 10 yêu cầu/giây một lần. Kết quả đó giữ ở `evidence/E2/chay-thu-truoc-khi-sua-script.jsonl`, không tính vào bảng. Đã chạy lại từ đầu.
- E2 chạy thêm ba mức 60, 75, 90 yêu cầu/giây (3 lần mỗi mức) vì mức 100 đã chạm điều kiện dừng. Phép YC9 bắt đầu lúc 08:12:56 UTC bị tôi ngắt sau khoảng một phút khi còn ở chặng "bật", chưa tắt gì; đã chạy lại từ đầu.

## I. Khối 3 và lúc vào khối 4 (24/12)
- Đối tượng tạm của khối 3: NodePort `eval-edge`, các đối tượng trong `eval-bench`, bản ghi SPIRE `spiffe://ztlab.local/eval/*`, thư mục `~/eval-gen` trên aws_security. Đã xóa hết; hai namespace `eval-bench` xóa lúc 12:07 UTC.
- YC9 tắt rồi bật lại ba lần: Promtail ở hai cụm, Grafana, incident-analyzer. Đã bật lại đủ. Nhật ký sinh ra trong lúc tắt bị mất một phần, xem `evidence/K1/sau-yc9.json`.
- Kiểm tra trạng thái lúc 12:10 UTC: đạt hết (`evidence/he-thong-cuoi.txt`). So với ảnh chụp ban đầu: 0 thay đổi chưa rõ nguyên nhân (`evidence/F4/`).
- ConfigMap `grafana-dashboards` cũng đổi: các biểu đồ lấy đường dẫn từ thân dòng nhật ký thay vì từ nhãn, vì bước 4.1 bỏ nhãn đó.
- Khối 4 bật lưu lượng lúc 12:11:31 UTC, bắt đầu tính từ 12:26:31 UTC. Quy tắc đếm viết trước ở `evidence/G3/QUY-TAC.md`.
- Quan sát trong khối 4 (24/12, 13:10 UTC): luật BFLA và Lateral Movement báo nhiều trên bốn tài khoản nhiễu N2. Riêng `DELETE /workshop/api/management/shop/orders/*` của người dùng thường bị OPA từ chối với lý do `service_acl` thay vì `insufficient_role`, nên luật Lateral Movement ghi chủ thể là BFF. Không đổi luật, không đổi bộ sinh nhiễu; đếm đúng theo quy tắc đã viết trước.
- Lịch sử cho mô hình thiếu 03:53:30–04:00 ngày 24/12: lúc đó BFF đang được thay bản, nhật ký có dòng khởi động không phải JSON nên bộ xuất từ chối. Cũng thiếu 16:12–16:36 ngày 23/12 (sự cố Loki) và 06:55–12:11 ngày 24/12 (chỉ có phép đo tải, không có lưu lượng nền).
- **MailHog hết bộ nhớ, 18:41:36 UTC ngày 24/12**, tự chạy lại sau 1 giây. Không ảnh hưởng số đo của G3 (`evidence/SUCO/mailhog-oom-24-12.txt`).
- Dọn đĩa máy quản trị 2026-12-25T06:34:45Z, người dùng đồng ý: bản cũ của Claude Code, agy, snap (gcloud, kubectl), cache snap và apt. Không đụng volume, ổ ảo, bằng chứng.
- **Đứt đường hầm trên máy quản trị, 10:33:34–10:36:24 UTC ngày 25/12** (`evidence/SUCO/dut-duong-ham-25-12.txt`). Loại khỏi 24 giờ của G3 và chạy bù.

## J. Hết khối 4 và báo cáo cuối (25/12)
- Đủ 24 giờ hợp lệ lúc 12:34:31 UTC ngày 25/12 (T1 = 1798202071), gồm 8 phút chạy bù. Hai mô hình đã đóng băng được chấm đúng một lần lúc 13:08 UTC (`evidence/G3/lan-cham.txt`), đầu vào ghi mã băm ở `evidence/G3/dau-vao-mo-hinh.sha256`.
- Trong khối 4 không đổi cấu hình nào. So với cuối khối 3 chỉ có hai ConfigMap dữ liệu của OPA tự cập nhật (`evidence/F4/doi-chieu-sau-khoi4.txt`). Mã băm chính sách, luật cảnh báo, NetworkPolicy và ảnh container giống hệt lúc 12:10 UTC ngày 24/12 (`evidence/he-thong-cuoi.txt`). Không còn đối tượng nào có nhãn `eval=true`.
- A5: chụp lại bằng trình duyệt thật, không đặt sẵn trạng thái. Lúc thử có hai lần tự đặt cờ đăng nhập trong trình duyệt để xem trang phản ứng ra sao; trang vẫn về ô đăng nhập, và không dùng ảnh hay số nào từ hai lần đó. Bản BFF đang chạy không có cầu nối đăng nhập; bản có cầu nối (commit `0fc31629`) chưa đưa lên.
- Sửa trong script báo cáo: dòng F4 đếm lại số thư từ `evidence/F4/thu.json` (148/148), dòng E3 ghi đúng khoảng p50 (0,50–0,58 ms). Số đo gốc không đổi.
- Còn chạy sau báo cáo này: bộ sinh lưu lượng của khối 4 (`ev-bg`, `ev-hb`, `ev-n2`), bộ xuất nhật ký, bộ canh và các đường hầm `pf-*`. Đợt bổ sung B1 cần chúng tới khoảng 06:10 UTC ngày 26/12. B1 có tấn công BOLA nên mọi số của khối 4 dừng ở T1. Kết quả B1 báo riêng, không nằm trong gói này.
- Nhật ký thô giữ trên máy quản trị ở `eval-results/runs-raw/` (không đóng gói).

## K. Đợt bổ sung B1 và dừng đo (26/12)
- B1 chạy 13:30 UTC 25/12 đến 05:51 UTC 26/12: 40/40 lượt hợp lệ. Kết quả ở `evidence/B1-KHONG-RO-CHU/KET-QUA-B1.md`, tách khỏi 60 mục của báo cáo chính.
- Lệnh chấm chạy hai lần: lần đầu dừng vì trùng tên thư mục kết quả, chưa in hay ghi điểm nào; lần hai cùng đầu vào và cùng mã.
- So sánh với luật đơn giản (`scripts/b1_so_sanh.py`) viết sau khi đã xem điểm.
- 06:48 UTC: dừng lưu lượng nền (`ev-bg`, `ev-hb`, `ev-n2`), bộ xuất nhật ký, bộ lấy mẫu và các bộ canh. `ev-bg` bị treo khi dừng nên phải kết thúc tiến trình; không còn gửi yêu cầu nào từ 06:48.
- Còn chạy: `ev-host` và các đường hầm `pf-*`.
- Kiểm tra trạng thái sau khi dừng: đạt hết, mã băm cấu hình giống trước B1 (`evidence/B1-KHONG-RO-CHU/he-thong-sau-b1.txt`). Không đổi cấu hình nào trong B1.

## L. Đợt bổ sung B2 (26–28/12)
- Thu 12:30 UTC 26/12 đến 18:14 UTC 27/12: 72/72 lượt hợp lệ. Kết quả ở `evidence/B2-DA-DANG/KET-QUA-B2.md`, tách khỏi 60 mục của báo cáo chính.
- Kế hoạch, mã chấm và hai mô hình khóa lúc 12:15 UTC 26/12. Chấm một lần, 09:09–09:16 UTC 28/12 (`lan-cham.txt`). Việc chấm trễ khoảng 14 giờ so với dự kiến; dữ liệu và mã không đổi trong thời gian chờ.
- Dữ liệu lab có thêm 24 báo cáo sửa xe do chủ tạo qua API thường, cùng dữ liệu của lưu lượng bình thường. Không đổi cấu hình nào: mã băm cấu hình và image giống sau B1 (`he-thong-sau-b2.txt`).
- Lưu lượng nền tự dừng lúc 09:08 UTC 28/12 sau đủ 46 giờ. Đã dừng bộ xuất log và bộ canh `ev-guard`, xóa thư mục tạm chứa cookie phiên của bộ sinh. Còn chạy: `ev-host` và các đường hầm `pf-*`.
- 28/12, sau khi hết thời gian tính điểm: MailHog (01:19 UTC) và incident-analyzer (04:03 UTC) bị thiếu bộ nhớ rồi tự khởi động lại.
- Máy quản trị: xóa bộ nhớ đệm apt, môi trường Python thử bản vá (danh sách gói ở `~/zt-fix-20261223/venv-requirements.txt`) và trình duyệt Playwright. Không xóa bằng chứng hay volume nào.
- Theo yêu cầu của người dùng, log và kết quả được đẩy lên kho riêng tư `kltn-data`, nhánh `eval-20261226` (`scripts/push_kltn_data.sh`).
