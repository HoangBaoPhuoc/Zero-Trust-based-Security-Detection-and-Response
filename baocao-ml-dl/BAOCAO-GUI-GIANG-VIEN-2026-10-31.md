# BÁO CÁO TIẾN ĐỘ KHÓA LUẬN TỐT NGHIỆP

**Đề tài:** Phát hiện và phản ứng với tấn công vượt quyền truy cập đối tượng (BOLA) bằng học máy, dựa trên nhật ký
danh tính và ủy quyền của hạ tầng Zero Trust trong môi trường hybrid-cloud (AWS và OpenStack)

**Giảng viên hướng dẫn:** ThS. Đỗ Thị Phương Uyên
**Thời điểm báo cáo:** 31/10/2026
**Giai đoạn theo đề cương:** Giai đoạn 3 – Sinh dữ liệu (đến tuần 3 tháng 11/2026)

---

## 1. Tóm tắt

Trong kỳ báo cáo này, em đã (1) triển khai lại toàn bộ hệ thống Zero Trust trên tài khoản AWS mới, (2) kiểm chứng
các cơ chế bảo mật và chạy thử toàn bộ quy trình thu dữ liệu trong 2 giờ, và (3) bắt đầu đợt thu dữ liệu chính thức
150 giờ vào lúc 11:34 ngày 31/10/2026 (giờ Việt Nam), dự kiến hoàn thành vào khoảng ngày 7–9/11/2026.

Trong lần chạy thử, em phát hiện và sửa một lỗi trong cách định nghĩa đặc trưng nhóm A (mục 4). Kết quả mô hình
học máy hiện **chưa có số liệu đáng tin cậy**, vì dữ liệu mới chỉ ở quy mô thử nghiệm; kết quả chính thức sẽ có sau khi
hoàn tất thu dữ liệu.

| Nội dung | Tình trạng |
|---|---|
| Triển khai hạ tầng AWS + OpenStack | Hoàn thành |
| Kiểm chứng cơ chế bảo mật (mTLS, chính sách PDP) | Đạt |
| Chạy thử quy trình thu dữ liệu (2 giờ) | Hoàn thành, quy trình chạy trọn vẹn |
| Thu dữ liệu chính thức (≥150 giờ, ≥100 lượt tấn công) | **Đang thực hiện** |
| Huấn luyện và đánh giá mô hình | Chờ dữ liệu |

---

## 2. Hạ tầng

### 2.1 Triển khai lại

Do thay đổi tài khoản AWS (gói miễn phí), em đã triển khai lại toàn bộ hạ tầng. Gói miễn phí không cho phép loại máy
`t3.medium` dự kiến ban đầu, nên ba nút của cụm Kubernetes được chuyển sang `m7i-flex.large` (2 vCPU, 8 GiB), là loại
được gói này cho phép. Các thành phần khác (gateway, bastion, SIEM, security) giữ nguyên cấu hình. Phía OpenStack chạy
trên máy ảo Google Cloud, kết nối với AWS bằng WireGuard.

Việc triển khai tự động hoàn tất sau khoảng 53 phút. Có hai sự cố nhỏ, đã xử lý: thiếu môi trường chạy lệnh OpenStack,
và một dịch vụ định danh trên OpenStack khởi động trước khi lớp bảo mật Istio sẵn sàng nên cần khởi động lại.

### 2.2 Kiểm chứng

- mTLS ở chế độ nghiêm ngặt trên cả hai cụm; toàn bộ dịch vụ ứng dụng hoạt động bình thường.
- 10/10 kịch bản kiểm thử đạt. Các lời gọi vượt quyền chức năng (BFLA) bị chặn 4/4; di chuyển ngang (lateral movement)
  bị chặn 5/5; truy cập bị từ chối 14/14; dò mật khẩu 15/15 lần đều bị từ chối và được ghi nhật ký.
- Tấn công BOLA đến được ứng dụng mà tường lửa ứng dụng (WAF) không ghi nhận. Điều này phù hợp với đề cương: BOLA là
  yêu cầu hợp lệ về mặt giao thức nên chỉ có thể phát hiện qua phân tích hành vi.
- Độ trễ quyết định của bộ chính sách (PDP) ở phân vị 99 là 2,7 ms (AWS) và 2,1 ms (OpenStack), thấp hơn nhiều so với
  chỉ tiêu 20 ms. Độ trễ phụ trội đầu-cuối của mTLS cộng OPA ước tính từ nhật ký proxy là khoảng 7 ms ở phân vị 99. Phép
  đo chính thức đầu-cuối em chưa hoàn thành, sẽ thực hiện lại sau khi thu dữ liệu xong.

---

## 3. Chạy thử quy trình thu dữ liệu (2 giờ)

Em chạy thử toàn bộ quy trình trong 2 giờ để kiểm tra trước khi thu chính thức: lưu lượng nền, lưu lượng nhiễu, 29 lượt
tấn công thuộc 6 họ (BOLA, BFLA, lateral movement, brute force, access denied, large response), xuất nhật ký, dựng đặc
trưng, huấn luyện và đánh giá thử.

**Kết quả:**
- Quy trình chạy trọn vẹn, không có lượt tấn công nào bị hủy.
- Có 12 lượt BOLA do 3 tài khoản tấn công luân phiên thực hiện (69 cửa sổ 5 phút mang nhãn tấn công). Điều này tránh việc
  mô hình học theo tên tài khoản.
- Nhịp tấn công nhanh và chậm khác nhau rõ rệt, đúng thiết kế biến thể.
- Nhóm đối chứng âm cho PR-AUC 0,0625, gần tỉ lệ nền 0,0475.

**Lưu ý:** các chỉ số mô hình trong lần chạy thử (ví dụ recall 0,47 tại FPR 1%) **không dùng để kết luận**, vì tập kiểm thử
chỉ có 19 cửa sổ dương thuộc 3 lượt tấn công. Lần chạy thử chỉ nhằm xác nhận quy trình hoạt động.

Lần chạy thử đầu bị dừng do bộ kiểm tra nạn nhân của em xác định sai chủ sở hữu bài đăng (ứng dụng crAPI gắn nhầm email
tác giả ở một số bài). Em đã sửa cách xác định (dùng mã xe thay cho email) và chạy lại thành công. Thay đổi này không
ảnh hưởng đến đặc trưng, mô hình hay nhãn.

---

## 4. Lỗi định nghĩa đặc trưng và cách xử lý

Sau lần chạy thử, em kiểm tra riêng phạm vi "cùng người dùng" (so các cửa sổ tấn công của một tài khoản với cửa sổ bình
thường của chính tài khoản đó), vì đây là phép so sánh chặt nhất, loại bỏ khả năng mô hình chỉ phân biệt "tài khoản tấn
công" với "tài khoản khác".

**Phát hiện:** đặc trưng "số đối tượng mới" của nhóm A phân biệt kém (AUC = 0,531, gần ngẫu nhiên).

**Nguyên nhân:** khi trích xuất mã đối tượng từ đường dẫn, em đã tính cả mã bài đăng cộng đồng (`/posts/<mã>`). Bài đăng
cộng đồng là nội dung công khai, không có chủ sở hữu, nên việc đọc chúng không vi phạm quyền sở hữu đối tượng. Lưu lượng
nền duyệt nhiều bài mỗi cửa sổ, làm đặc trưng này của người dùng bình thường ngang với lượt tấn công BOLA.

**Xử lý:** em loại mã bài đăng công khai khỏi định nghĩa đối tượng, phù hợp với định nghĩa BOLA trong đề cương (vi phạm
quyền sở hữu đối tượng). Sau sửa, trên dữ liệu chạy thử, AUC của "số đối tượng mới" tăng từ 0,531 lên 0,826.

| Đặc trưng nhóm A | AUC trước sửa | AUC sau sửa |
|---|---|---|
| Số đối tượng mới | 0,531 | 0,826 |
| Tỉ lệ đối tượng mới | 0,392 | 0,809 |

Việc sửa chỉ ảnh hưởng bước dựng đặc trưng, không ảnh hưởng nhật ký thô đang thu, nên đợt thu dữ liệu không phải dừng.
Em xin nêu rõ rằng đây là chỉnh sửa định nghĩa đặc trưng được thực hiện sau khi quan sát dữ liệu chạy thử; em chưa xem
bất kỳ kết quả kiểm thử nào của dữ liệu chính thức. Em đã đóng băng lại mã đặc trưng và mã đánh giá trước khi thu.

---

## 5. Thu dữ liệu chính thức

- **Bắt đầu:** 11:34 ngày 31/10/2026 (giờ Việt Nam). Các bước kiểm tra trước thu đều đạt.
- **Cách thực hiện:** các khúc thu 370 phút liên tiếp, mỗi khúc có lưu lượng nền, lưu lượng nhiễu và chiến dịch tấn công
  gồm 29 biến thể lặp lại. Khúc nào có sự cố sẽ không được tính vào 150 giờ.
- **Tiến độ lúc 14:30 ngày 31/10:** đang chạy ổn định, đã ghi nhận lượt tấn công thứ 12, chưa có lỗi hay lượt bị hủy.
- **Dự kiến hoàn thành:** khoảng 14:00–15:00 ngày 7/11/2026 nếu không có sự cố. Mỗi khúc bị lỗi sẽ làm chậm thêm khoảng 7
  giờ, nên có thể kéo dài đến ngày 8–9/11.

**Rủi ro:** đợt thu trước đó mất một khúc do đường truyền thu nhật ký bị đứt hơn 8 giờ mà không được phát hiện. Em đã viết
lại cơ chế tự nối lại, nhưng chưa thử trên đường truyền thật. Em sẽ kiểm tra thủ công định kỳ trong suốt đợt thu.

---

## 6. Đối chiếu chỉ tiêu của đề cương

| Chỉ tiêu | Hiện trạng |
|---|---|
| 100% lời gọi nội bộ qua mTLS, SPIFFE và PDP | Đạt, trừ một ngoại lệ có chủ đích cho cổng web phục vụ truy cập quản trị (sẽ ghi trong luận văn) |
| BFLA, lateral movement, thiết bị không đạt chuẩn bị chặn | Đạt (4/4, 5/5, 14/14) |
| Phụ trội mTLS + OPA ≤ 20 ms ở p99 | Quyết định PDP đạt (≤ 2,7 ms); phép đo đầu-cuối chính thức sẽ thực hiện sau |
| ≥ 150 giờ lưu lượng nền | Đang thu |
| ≥ 100 lượt tấn công độc lập | Đang thu |
| Recall ≥ 0,80 tại FPR 1%; A+B vượt A và baseline | Chờ dữ liệu |
| Recall ≥ 70% trên biến thể chưa thấy; đối chứng âm | Chờ dữ liệu |
| Độ trễ cross-cloud đo riêng | Sẽ thực hiện; ghi nhận ban đầu cho thấy một dịch vụ xử lý mất khoảng 2,4 giây mỗi yêu cầu, nguyên nhân chưa xác định |

---

## 7. Hạn chế đã biết

- Hệ thống dùng một vùng tin cậy (trust domain) duy nhất nên các đặc trưng cross-cloud của nhóm B gần như không đổi;
  điều này có thể làm nhóm B ít đóng góp, và em sẽ báo cáo kết quả đó một cách trung thực.
- Họ tấn công lateral movement chưa sinh ra cửa sổ tấn công dùng được trong dữ liệu; WAF đang ở chế độ chỉ phát hiện.
- Chỉ khoảng một nửa sự kiện của bộ chính sách gán được cho người dùng cụ thể, phần còn lại là lời gọi giữa các dịch vụ
  không mang thông tin người dùng theo thiết kế. Các lời gọi BOLA đều gán được.
- Chi phí chạy hạ tầng AWS trong khoảng 7 ngày liên tục chưa được kiểm tra đối chiếu với hạn mức của gói miễn phí.

---

## 8. Kế hoạch tiếp theo

| Thời gian | Công việc |
|---|---|
| Đến ~7–9/11 | Hoàn tất thu dữ liệu; theo dõi và kiểm tra chất lượng sau mỗi khúc |
| Tuần 4 tháng 11 | Dựng đặc trưng nhóm A/B từ nhật ký thô; huấn luyện và đánh giá ba cấu hình (baseline, A, A+B) |
| Tháng 12 | Đo độ trễ chính thức; phân tích SHAP và hiện tượng đường tắt; chạy chế độ shadow và cảnh báo kèm bằng chứng |
| Cuối 12/2026 – 01/2027 | Hoàn thiện báo cáo khóa luận và chuẩn bị bảo vệ |

## 9. Đề nghị ý kiến của giảng viên

1. Việc chỉnh định nghĩa đặc trưng nhóm A (loại bài đăng công khai, mục 4) có phù hợp với yêu cầu của đề cương không.
2. Nếu nhóm B không vượt nhóm A trên dữ liệu chính thức, em báo cáo kết quả đó cùng phân tích nguyên nhân; xin thầy/cô
   xác nhận hướng này.
