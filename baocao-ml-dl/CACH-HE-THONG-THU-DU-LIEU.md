# Cách hệ thống thu dữ liệu hoạt động

Tài liệu này giải thích hệ thống thu dữ liệu đang chạy làm việc gì, theo thứ tự nào, và tự xử lý sự cố ra sao. Nội dung lấy từ mã nguồn trong thư mục `tests/` và nhật ký đang chạy (đợt thu thật lần hai, bắt đầu 11:34 ngày 31/10/2026, giờ Việt Nam).

## 1. Tóm tắt trong 30 giây

Hệ thống giả lập người dùng thật dùng ứng dụng crAPI suốt nhiều giờ. Trong lúc đó, thỉnh thoảng một "kẻ tấn công" thực hiện tấn công BOLA. Toàn bộ nhật ký (Envoy, OPA, BFF, Keycloak) được thu vào Loki. Mỗi cuộc tấn công được ghi lại giờ bắt đầu và kết thúc vào một sổ riêng, sau này dùng sổ đó để đánh nhãn nhật ký. Dữ liệu được cắt thành các khúc 370 phút. Khúc nào có log liên tục mới được tính giờ. Cộng đủ 150 giờ hợp lệ thì dừng.

```
        ┌─────────────────────── mỗi khúc 370 phút ───────────────────────┐
        │  N1 (người dùng bình thường)  ─┐                                │
        │  N2 (nhiễu lành tính)          ├─► crAPI ─► Envoy/OPA/BFF log ─►│─► Loki
        │  A  (tấn công, xen vào nền)   ─┘                                │
        │        │                                                        │
        │        └─► sổ lượt tests/runs.jsonl (ai, khi nào, kiểu gì)      │
        └─────────────────────────────────────────────────────────────────┘
                         │ hết khúc
                         ▼
   chấm khúc (valid / gap / aborted / low_quality) → xuất log ra tệp → dựng đặc trưng → khúc kế
```

## 2. Ba loại lưu lượng chạy cùng lúc

Cả ba chạy song song trong cùng một khúc. Tấn công cố ý chạy xen giữa lưu lượng nền, vì nếu chạy khi hệ thống rảnh, mô hình sẽ học nhầm rằng "có tải = bình thường, vắng tải = tấn công".

### 2.1. N1 — người dùng bình thường (`tests/crapi_load_n1.sh`)

- Có 8 "luồng người dùng" chạy song song.
- Mỗi luồng lặp lại: đăng nhập tạo phiên, làm một chuỗi thao tác hợp lệ, nghỉ vài giây, mở phiên mới.
- Giữa hai thao tác nghỉ ngẫu nhiên 0,4–4 giây. Nhịp không đều là chủ ý, vì nền đều tăm tắp là đặc trưng giả mà mô hình dễ học nhầm.
- Mỗi phiên chọn ngẫu nhiên một hồ sơ:
  - **Khách xem (50%)**: xem bảng điều khiển, sản phẩm, bài cộng đồng, thỉnh thoảng đăng bài.
  - **Người mua (25%)**: thêm mã giảm giá, đặt đơn, có bước xác thực tăng cường (step-up) thật mỗi phiên.
  - **Thợ máy (15%)**: dùng tài khoản merchant01, xem yêu cầu dịch vụ.
  - **Phiên dài (10%)**: làm mọi thao tác, phiên dài 60–120 phút.
- Ngoài ra có một luồng riêng, hồ sơ **ultra_long**, chạy khoảng 5 giờ liên tục, chỉ gửi 1 yêu cầu mỗi 5–10 phút. Mục đích là kiểm tra token và chứng chỉ SPIFFE vẫn được gia hạn đúng trong phiên rất dài.
- Hai luồng đầu tiên luôn mở phiên bằng tài khoản nạn nhân (victim), vì chỉ tài khoản nạn nhân mới có xe để xem vị trí xe một cách hợp lệ.
- Mỗi giờ N1 tự tính tỉ lệ phản hồi khác 200. Vượt 1% thì ghi cờ dừng, để không thu dữ liệu bẩn.
- N1 ghi một "nhịp tim" mỗi 30 giây. Chiến dịch tấn công dùng nhịp tim này để biết nền còn sống hay không.

### 2.2. N2 — nhiễu lành tính (`tests/crapi_noise_n2.sh`)

N2 tạo những hành vi bị hệ thống từ chối (deny) nhưng không phải tấn công. Nếu không có N2, mô hình sẽ học "bị từ chối = tấn công", quá dễ và vô nghĩa. Có 5 kiểu:

1. Sai vai trò (`role_mismatch`).
2. Hết phiên (`session_expired`).
3. Thiết bị suy giảm tư thế (`posture_degraded`).
4. Bỏ dở bước xác thực tăng cường (`stepup_abandoned`).
5. Máy khách thử lại (`client_retry`).

Mỗi phiên nhiễu có tham số khác nhau (số lần, khoảng cách, có khôi phục hay không) để mô hình không học được một "chữ ký" cố định. Mỗi phiên được ghi vào sổ lượt với lớp `benign_noise`. Chỉ 10% phiên nhiễu rơi vào ba tài khoản tấn công, 90% còn lại rải qua victim01–victim15. Nhờ vậy nhiễu không che mất tín hiệu BOLA.

### 2.3. A — chiến dịch tấn công (`tests/crapi_campaign_phaseb.sh`)

- Danh sách biến thể đọc từ `policy/variant-split.yaml`, không ghi cứng trong mã. Tổng cộng **25 biến thể** thuộc 7 họ: BOLA (8), BFLA (4), brute force (4), large response (4), lateral movement (2), access denied (2), leo thang đặc quyền (1).
- Mỗi họ chia hai nhóm: **train** (nhịp *burst*) và **holdout** (nhịp *slow_drip*), để sau này thử mô hình trên biến thể chưa từng thấy.
- Chỉ họ BOLA là mục tiêu của mô hình học máy. Các họ còn lại dùng để kiểm chứng chính sách chặn tại PDP và làm lưu lượng bất thường đối chứng.

## 3. Vòng thu ngoài: lặp từng khúc đến khi đủ 150 giờ

Phiên tmux tên `collect` chạy `tests/auto_after_gate.sh`, sau đó là `tests/phaseb_collect_loop.sh`.

### 3.1. Điều kiện để bắt đầu thu thật

`auto_after_gate.sh` chờ cổng thử 2 giờ chạy xong. Nó chỉ cho thu thật khi cổng thoát sạch (`GATE_EXIT=0`) và đạt các tiêu chí đã chốt trước khi xem kết quả (đủ lượt BOLA trong tập huấn luyện, A+B không tệ hơn A, đối chứng âm không vượt hai lần tỉ lệ nền). Nếu đạt, nó cất dữ liệu cũ sang tên có dấu thời gian (không xóa), ghi mã băm sha256 của các tệp phương pháp (`ml/features_v2.py`, `ml/evaluate.py`, `ml/score.py`, `policy/variant-split.yaml`) vào `results/final/FROZEN.sha256`, rồi mới bắt đầu thu. Việc đóng băng này để sau này không ai sửa phương pháp sau khi đã thấy dữ liệu.

### 3.2. Mỗi vòng lặp làm gì

1. **Tính giờ hợp lệ hiện có.** Nếu đã đủ 150 giờ thì dừng vòng thu.
2. **Kiểm tra trước khi mở khúc** (`tests/phaseb_chunk_preflight.sh`):
   - Chứng chỉ thiết bị còn hạn, cổng BFF qua mTLS phản hồi.
   - Loki báo sẵn sàng.
   - Gửi một yêu cầu cố ý bị từ chối (từ `crapi-web` sang `crapi-workshop`) và chờ thấy quyết định từ chối đó xuất hiện trong Loki. Bước này chứng minh OPA đang thật sự sinh ra nhật ký quyết định, vì đường truyền có thể vẫn có log mới do gửi bù trong khi OPA đã ngừng.
   - Một trong ba bước thất bại thì vòng thu dừng và chờ người xử lý, không mở khúc.
3. **Mở khúc 370 phút** bằng `tests/collect_chunked.py`. Bộ này ghi vào sổ lượt một bản ghi "bắt đầu", rồi chạy toàn bộ tải của khúc.
4. **Giám sát trong khúc.** Cứ 10 giây, `collect_chunked.py` hỏi Loki xem log của từng cụm (AWS, OpenStack) có dòng mới trong 30 giây gần nhất không. Quãng không có log mới dài hơn 60 giây sẽ làm khúc bị đánh `gap`.
5. **Hết 370 phút**, bộ này kết thúc toàn bộ tiến trình của khúc và chấm trạng thái:
   - `valid`: log của cả hai cụm liên tục. Chỉ khúc này được cộng giờ.
   - `gap`: log đứt quá 60 giây ở ít nhất một cụm.
   - `aborted`: khúc bị ngắt giữa chừng.
   - `low_quality`: log liên tục nhưng không dùng được, ví dụ log BFF gần như trống (đường WireGuard sập) hoặc tỉ lệ phản hồi khác 200 quá cao.
6. **Hậu kỳ** (`tests/phaseb_chunk_postprocess.sh`): xuất log của khúc từ Loki ra tệp nén ngay (Loki chỉ giữ dữ liệu có thời hạn), kiểm tra không có luồng nào rỗng, rồi dựng bảng đặc trưng ở ba độ rộng cửa sổ 60, 300, 600 giây. Bản xuất rỗng thì khúc bị hạ xuống `aborted`, không tính giờ. Lỗi dựng đặc trưng không làm mất giờ, vì dữ liệu thô đã lưu an toàn, có thể dựng lại sau. Bước này mất khoảng 38 phút.
7. **Kiểm tra tỉ lệ lượt tấn công bị hủy** trong khúc vừa đóng.
8. **Nghỉ 30 giây**, quay lại bước 1.

### 3.3. Khi nào vòng thu tự dừng và báo

- Tiền kiểm thất bại.
- 3 khúc `gap` liên tiếp.
- 1 khúc `low_quality`.
- Bản xuất rỗng (hậu kỳ lỗi).
- Hơn 20% lượt tấn công trong một khúc bị hủy (chỉ áp dụng khi khúc có ít nhất 5 lượt).

### 3.4. Khi đủ 150 giờ

Vòng thu chạy **một lần duy nhất** bước đánh giá cộng dồn từ bảng đặc trưng của các khúc hợp lệ, rồi chờ xác nhận thủ công. Giữa chừng không chạy đánh giá cộng dồn nữa, để không "nhìn trộm" kết quả rồi chỉnh theo.

### 3.5. Ước lượng thời gian

Một chu kỳ gồm khoảng 6,17 giờ dữ liệu hợp lệ cộng khoảng 45 phút kiểm tra và xử lý, tức khoảng 6,9 giờ thực. Cần khoảng 25 khúc, tương đương khoảng 7 ngày. Mỗi khúc bị lỗi thêm khoảng 7 giờ.

## 4. Bên trong một khúc

`tests/phaseb_chunk_workload.sh` chạy theo thứ tự:

1. Ghi lại thời điểm bắt đầu hiệu lực của chứng chỉ SPIFFE của BFF, để so sánh sau khi chứng chỉ được gia hạn.
2. Khởi động **N1** và **N2**, thời lượng dài hơn khúc 20 phút để chúng không tự tắt trước khi khúc kết thúc.
3. **Chờ 60 giây** cho nền ổn định.
4. Ở giờ thứ 4 rưỡi, một tiến trình riêng kiểm tra chứng chỉ SPIFFE đã được gia hạn tự động mà không làm đứt phiên.
5. Khởi động **chiến dịch tấn công A** với 2 vòng lặp, các lượt cách nhau 600 giây, hạn chót là 180 giây trước khi khúc kết thúc.
6. Chờ cho đến khi `collect_chunked.py` kết thúc khúc.

## 5. Chiến dịch tấn công chọn và chạy từng lượt thế nào

### 5.1. Thứ tự các lượt

- Hàng đợi xếp **vòng tròn giữa các họ** để mọi họ đều có lượt sớm trong khúc, bất kể khúc bị cắt ở đâu.
- Họ BOLA được **3 suất mỗi vòng** và quay vòng qua 8 biến thể của nó. Vì vậy một lần duyệt hàng đợi có 29 lượt, trong đó 12 lượt BOLA (đây là lý do số "lượt" là 29 trong khi số biến thể là 25).
- Trong mỗi họ, biến thể có **ít lượt hoàn thành nhất** chạy trước, nên các khúc sau tự bù cho biến thể mà khúc trước chưa kịp chạy.
- Hai lượt cách nhau **ít nhất 600 giây**, vì cửa sổ đặc trưng rộng nhất là 10 phút. Nếu một cửa sổ chứa cả lượt train lẫn lượt holdout, ranh giới hai nhóm sẽ bị rò.
- Các lượt chạy **tuần tự**, không bao giờ hai lượt chạy chồng nhau.

### 5.2. Tài khoản tấn công

Với họ BOLA, tài khoản tấn công luân phiên giữa `testuser01`, `testuser02`, `merchant01`. Nhãn `target_entity` trong sổ lượt được đặt đúng bằng tài khoản đăng nhập đó. Nếu chỉ dùng một tài khoản, mô hình có thể học "nhận ra tên tài khoản" thay vì học hành vi (đã từng xảy ra ở lần thu đầu).

### 5.3. Kiểm tra trước mỗi lượt

- **Nền N1 còn sống không?** Nếu nhịp tim N1 mất hoặc quá cũ (hơn 180 giây), lượt bị ghi `aborted` và không chạy.
- **Lượt có kịp xong trước hạn chót của khúc không?** Thời gian cần là thời lượng lượt (30 phút với `slow_drip`, gần 0 với `burst`) cộng 300 giây. Không kịp thì bỏ qua (không ghi `aborted`), tránh để lượt bị cắt ngang. Biến thể bị bỏ có ít lượt nên khúc sau sẽ được xếp lên trước.

### 5.4. Một lượt BOLA diễn ra thế nào (`tests/crapi_bola.sh`)

Các tham số của biến thể được truyền vào kịch bản qua biến môi trường (nhịp, số nạn nhân, thời lượng).

1. Đăng nhập bằng tài khoản tấn công, qua cổng BFF với chứng chỉ thiết bị hợp lệ. Đây là người dùng hợp lệ, không có gì bất thường ở bước này.
2. Quét các trang bài đăng cộng đồng (tối đa 200 trang × 30 bài) để thu **mã xe của người khác**. Ứng dụng crAPI để lộ mã xe trong trường tác giả của bài đăng.
3. Rút ngẫu nhiên đúng số nạn nhân mà biến thể yêu cầu (2, 3, 8 hoặc 10), khác nhau giữa các lượt.
4. Với mỗi nạn nhân, gọi `GET /identity/api/v2/vehicle/<mã>/location`. Chỉ tính là BOLA thành công khi phản hồi là 200 **và** email chủ xe khác email kẻ tấn công.
5. Nhịp giữa các yêu cầu:
   - `burst`: nghỉ 0–0,1 giây.
   - `slow_drip`: trải đều 30 phút, mỗi lần nghỉ ngẫu nhiên từ 0,5 đến 1,5 lần giá trị trung bình.
6. Đo đối chứng: truy vấn nhật ký WAF trong **đúng khoảng thời gian của lượt**. Số bản ghi CRS trên đường dẫn BOLA phải bằng 0, nhằm chứng minh tấn công này không có chữ ký để bộ luật WAF phát hiện (đó là luận điểm trung tâm của đề tài).

Các họ khác chạy tương tự với kịch bản riêng (`crapi_bfla.sh`, `crapi_brute_force.sh`, `crapi_large_response.sh`, `crapi_lateral_movement.sh`, `crapi_access_denied.sh`, `crapi_privilege_escalation.sh`).

### 5.5. Ghi sổ lượt (`tests/crapi_run_campaign.sh`)

Mỗi lượt được bọc bởi tập lệnh này:

- Ghi giờ bắt đầu, chạy kịch bản, rồi ghi giờ kết thúc **làm tròn lên 1 giây** (để dòng log của yêu cầu cuối không bị loại khỏi cửa sổ gán nhãn).
- Mỗi kịch bản tự kiểm tra cuộc tấn công thật sự đã xảy ra (BOLA phải có 200 và chủ xe khác; BFLA phải có sự kiện bị từ chối theo vai trò; brute force phải có lỗi đăng nhập thật; large response phải trả hơn 1 MiB). Thoát mã 0 thì lượt là `attack`; không thì là `aborted` kèm lý do và **không tính** vào 100 lượt.
- Nếu khúc kết thúc đúng lúc một lượt đang chạy, tín hiệu SIGTERM được bắt để ghi lượt đó là `aborted` thay vì để nó biến mất khỏi sổ.
- Một dòng của sổ `tests/runs.jsonl` trông như sau: `run_id`, `scenario`, `variant_group` (ví dụ `train:bola_burst_hi`), `class`, `target_entity`, `t_start`, `t_end`, `status`, `exit_code`, và với BOLA có thêm danh sách nạn nhân.

**Điểm quan trọng:** không có tiêu đề hay dấu hiệu nào được chèn vào lưu lượng tấn công. Nếu có, mô hình sẽ học đúng dấu hiệu đó thay vì học hành vi thật.

## 6. Dòng dữ liệu: từ lưu lượng đến bảng đặc trưng

1. **Sinh nhật ký.** Mọi yêu cầu qua Istio được Envoy ghi lại (đường dẫn, mã phản hồi, thời gian, số byte, mã vết). Mọi lời gọi nội bộ được OPA ghi quyết định cùng danh tính SPIFFE nguồn và đích. BFF ghi nhật ký kiểm toán có mã phiên. Keycloak ghi sự kiện đăng nhập.
2. **Thu về Loki.** Promtail trên từng nút đẩy các luồng này qua đường hầm tới Loki trên máy ảo.
3. **Xuất ra tệp.** Hết khúc, hậu kỳ xuất từng luồng ra tệp nén trong `results/final/chunks/<mã khúc>/` (ví dụ `envoy.jsonl.gz`, `opa.jsonl.gz`).
4. **Gán người dùng.** Envoy không ghi tên người dùng, nên bộ dựng đặc trưng ghép qua cookie phiên (từ nhật ký BFF) hoặc JWT. Các bước nhảy giữa dịch vụ được nối bằng `x-request-id`.
5. **Tính đặc trưng** trên cửa sổ 5 phút trượt mỗi 60 giây, riêng cho từng người dùng hoặc dịch vụ:
   - Nhóm A (14 đặc trưng) từ nhật ký Envoy: số yêu cầu, tỉ lệ lỗi 4xx/5xx, số đường dẫn, nhịp, số byte, thời gian phản hồi, số đối tượng đã truy cập và số đối tượng mới.
   - Nhóm B (12 đặc trưng) từ nhật ký OPA: số đích, số cặp nguồn–đích, số cặp mới, số lần và tỉ lệ bị từ chối, tỉ lệ gọi xuyên cloud, cùng 5 đặc trưng mở rộng.
6. **Gán nhãn offline.** Mỗi cửa sổ của một tài khoản được so với sổ lượt: trùng khoảng thời gian của một lượt `attack` thì mang nhãn tấn công (kèm họ, biến thể); trùng một phiên nhiễu thì mang nhãn `benign_noise`; còn lại là bình thường.

## 7. Cách hệ thống tự bảo vệ dữ liệu khỏi bị hỏng

- **Log đứt nhưng tới muộn:** Promtail giữ lô và gửi bù khi đường truyền nối lại, nên dữ liệu trong Loki trông liên tục dù đường truyền đã đứt. Vì thế hệ thống kiểm tra **độ tươi** trực tiếp mỗi 10 giây trong lúc thu, và kiểm lại bằng đếm theo từng bucket sau khi khúc kết thúc.
- **Máy hỏi Loki không được:** nếu cổng chuyển tiếp tới Loki chết, khoảng đó được ghi là mù (`probe_blind`) và để bước kiểm tra sau khúc quyết định.
- **Bộ thu chết giữa chừng:** khởi động lại sẽ đọc sổ, khúc nào có "bắt đầu" mà không có "kết thúc" được đóng lại bằng `aborted`. Sổ chỉ ghi thêm, không ghi đè.
- **Nền bị tắt:** các lượt còn lại bị ghi `aborted` thay vì chạy tấn công trên hệ thống rảnh.
- **Log BFF câm hoặc phản hồi lỗi quá nhiều:** khúc bị đánh `low_quality` và không được tính giờ.

## 8. Tệp quan trọng cần biết

- `tests/auto_after_gate.sh`: điều kiện cho phép thu và đóng băng phương pháp.
- `tests/phaseb_collect_loop.sh`: vòng thu ngoài, quy tắc dừng.
- `tests/phaseb_chunk_preflight.sh`: kiểm tra trước mỗi khúc.
- `tests/collect_chunked.py`: mở, giám sát, chấm và đóng từng khúc.
- `tests/phaseb_chunk_workload.sh`: tải của một khúc (N1, N2, chiến dịch A).
- `tests/phaseb_chunk_postprocess.sh`: xuất log và dựng đặc trưng sau khúc.
- `tests/crapi_load_n1.sh`, `tests/crapi_noise_n2.sh`: lưu lượng nền và nhiễu.
- `tests/crapi_campaign_phaseb.sh`: chọn thứ tự và chạy từng lượt tấn công.
- `tests/crapi_run_campaign.sh`: bọc một lượt và ghi sổ.
- `tests/crapi_bola.sh`: kịch bản BOLA.
- `policy/variant-split.yaml`: danh sách biến thể train/holdout (đã đóng băng).
- `tests/runs.jsonl`: sổ lượt và sổ khúc.
- `results/final/`: nơi đặt log đã xuất và bảng đặc trưng.
