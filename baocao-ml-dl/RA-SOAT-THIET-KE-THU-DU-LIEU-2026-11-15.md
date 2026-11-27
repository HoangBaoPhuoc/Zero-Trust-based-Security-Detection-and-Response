# Rà soát thiết kế thu dữ liệu — 15/11/2026

## Kết luận cập nhật

Có bằng chứng cụ thể về thiếu đối chứng hành vi trong dữ liệu development. Chưa đủ cơ sở quy việc B không cải thiện chủ yếu cho giới hạn nội tại của Zero Trust. Cần sửa thiết kế nền và kiểm lại định nghĩa object trước khi dùng thực nghiệm để kết luận về giả thuyết B. Điều này không chứng minh sau khi sửa B sẽ thắng A.

## Audit đã chạy trong phiên này

Read-only trên 21 cache development c0001–c0022 (không có c0019 valid), không đọc dữ liệu xác nhận mới. Script và kết quả nằm trong `results/collection-design-audit-20261115/`.

### 1. Các tài khoản attack không có đối chứng location hợp lệ cùng workflow

Pool gồm testuser01, testuser02, merchant01:

- 772 request location được matcher gán attack.
- 0 request location được matcher gán benign hoặc benign_noise.
- Nhóm user khác có 5.381 request location benign và 293 benign_noise.

Đây là thống kê request, không phải số lượt độc lập. Kịch bản N1 có gọi location hợp lệ nhưng chỉ khi `get_own_vehicle` trả UUID. Các tài khoản attack được đưa vào nền để có benign traffic, song không có cùng hành vi private-object hợp lệ trong dữ liệu đã kiểm. Same-user vì vậy chưa đủ để khử shortcut về workflow/loại object.

### 2. Hành vi đọc object công khai không xuất hiện trong bộ đếm object

Pool attack có 206.432 request nhãn benign; không request nào có `objs` khác rỗng. Trong đó 44.831 request đọc bài đăng ID chuỗi mờ đều không được tính là object.

`ml/features_v2.py:90` bỏ ID chuỗi mờ của bài đăng. Comment giải thích bằng việc bài đăng công khai và đồng thời viện dẫn AUC tăng từ 0,531 lên 0,826 khi bỏ. Đây là dấu hiệu quy tắc đặc trưng đã được cân nhắc theo kết quả: cần truy lại provenance, khai báo lựa chọn trên development và xác nhận độc lập; không coi dữ liệu cũ là test chưa được xem.

Không đồng nhất public với không có object: object có thể công khai và vẫn là đối tượng được truy cập. Nếu muốn tách private/public object phải có định nghĩa nguồn ngữ nghĩa rõ, áp dụng nhất quán cho A và A+B, và không chọn theo nhãn/kết quả. Quyền private cũng không được suy chỉ từ kiểu ID UUID/numeric so với chuỗi mờ.

Các cửa sổ âm trong evaluator còn có benign_noise, nên không suy từ request benign ở trên rằng mọi cửa sổ âm đều n_obj=0.

### 3. Phân bố ở cửa sổ cùng tài khoản

Selection: 31/31 cửa sổ dương có n_obj>0; 1.143/1.261 cửa sổ âm có n_obj=0, 118 cửa sổ âm còn lại có object. Fit: 207/207 dương có object; calibration: 65/65 dương có object. Đây là dấu hiệu bộ đếm HTTP có thể giải phần lớn khác biệt do cách dựng traffic, không chứng minh A đã học quyền object.

### 4. Các lỗi khác cần phân biệt

161 lượt BOLA lịch sử được load đều có victims_used. Chưa thấy việc fallback thiếu danh sách nạn nhân là nguyên nhân ở tập này. Audit sử dụng matcher hiện tại nên không thay thế đối chiếu ownership/request ground truth độc lập.

Log có lỗi cũ và source separation cần phân biệt như báo cáo trước. Audit hôm nay không đo đầy đủ tỷ lệ thiếu/mất/misjoin log ở từng hop; không kết luận tầng thu log hoàn toàn sạch. Việc dựng lại bảng giống hệt chỉ xác nhận tái lập, không xác nhận thiết kế dữ liệu đúng.

## Đề xuất sửa thiết kế tiếp theo

1. Giữ và báo nguyên trạng đợt đã khóa; không sửa seed, traffic hay feature giữa đợt rồi gộp chung dữ liệu.
2. Pilot version mới: cùng tài khoản vừa có quyền trên object riêng, vừa truy cập object khác không được phép; cả hai qua cùng route và đường Zero Trust. Cần xác minh ownership thực tế và nội dung trả về, không chỉ HTTP 200.
3. Có benign chạm object mới thật sự được phép, kể cả workflow report/creation; cân bằng hợp lý request count, số object, nhịp và thời gian. Không tạo bất thường dịch vụ chỉ ở attack để làm B thắng.
4. Định nghĩa lại object theo loại tài nguyên độc lập với nhãn, ghi public/private như phân loại có căn cứ nếu sử dụng; giữ đầy đủ HTTP object features cho A. Thử ablation quy tắc đếm trên development mới, khóa trước xác nhận.
5. Kiểm trace bằng request ID với ground truth riêng: user, object, action, owner/permission, expected/actual workload hops, decision và HTTP response. Không đưa metadata nhãn vào request/model.
6. Trước campaign dài, kiểm mỗi tài khoản có cả benign và attack cùng workflow, độ phủ log và join; dừng pilot nếu không đủ đối chứng.
7. Chỉ sau đó đánh giá B còn thông tin gì ngoài HTTP. Có thể B vẫn không cải thiện vì cùng workload/allow; kết quả lúc đó mới có cơ sở phân tích mạnh hơn.

## Ý nghĩa đối với nhận định trước

Nhận định trước về khác biệt service-level và object-level vẫn đúng về cơ chế. Nhưng ưu tiên nguyên nhân phải cập nhật: thiếu đối chứng trong dữ liệu là vấn đề đã đo được và cần giải quyết trước. Không dùng kết quả hiện tại để nói đề cương đã sai hoặc B không có ích.

Nguồn: OWASP API1:2023 https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/ ; Arp et al. https://www.usenix.org/conference/usenixsecurity22/presentation/arp ; mã và JSON audit trong repo như trên.
