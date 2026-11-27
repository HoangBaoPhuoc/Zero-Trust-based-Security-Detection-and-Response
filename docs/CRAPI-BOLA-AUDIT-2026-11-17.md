# Rà soát BOLA crAPI sau v4.4

Kết luận: chưa đủ căn cứ nói code đúng hết. V4.4 đã chặt hơn về ID/VIN/owner, evidence, method, transport và callback. Không có campaign end-to-end mới được chạy trong lượt audit này. Không sửa code trong lượt audit.

## Phát hiện còn mở

1. **Cao — vòng đời phiên không đủ lịch mặc định.** Protocol example tạo 40 episode (24 vehicle, 16 report). Chỉ tính warmup + gap đầu + tổng intervals + gap mỗi episode đã là 25.680 giây, tức 7,133 giờ; chưa tính setup/network. BFF source mặc định SESSION_MAX_AGE=21.600 giây, token refresh giữ created_at gốc. Runner v4.4 login các actor một lần trước thu; không dùng PairSessionClient. Bản deployment trên ctx-aws không khai báo env SESSION_MAX_AGE khi truy vấn. Cần adapter phiên theo matched pair cho v4 cả hai workflow, ngoài scored windows, thay vì chỉ keepalive. Chưa xác nhận biến môi trường bên trong image đang chạy nên giới hạn live 6h là suy luận từ source/default, không phải đo phiên live.

2. **Cao — các đường chạy legacy chưa được sửa đồng bộ.** tests/crapi_bola.sh vẫn tính success bằng HTTP 200 + email không rỗng/khác actor, chưa kiểm carId/coordinates/email khớp owner mục tiêu. Không tương đương bộ kiểm v4. services/bola-detector/attacks/bola_mechanic_report_scan.py vẫn gán attack metadata cho các ID ứng viên, không có xác minh ownership/outcome tương đương v4; ví dụ main thậm chí không gồm victim_report_id vừa tạo. Đây không tự chứng minh những request ấy không phải attempt; chỉ không chứng minh exploit thành công. Không dùng output legacy thay evidence v4.

3. **Vừa — v4 không fail fast khi response không xác minh được.** run() monkeypatch classify_response thành origin actor/owner nên transport không dừng theo response. Client.record ghi actual_outcome nhưng không raise; chỉ cuối toàn campaign validate mới loại dataset. Đã tái hiện trực tiếp: measurement 200 body={} ghi unverified_response và record trả về bình thường. Không phải dataset PASS sai cuối cùng, nhưng lãng phí nhiều giờ và che lỗi chức năng tới cuối. Transport failure còn gọi record trước khi Client.request cập nhật pending; cần giữ đúng body/evidence của request lỗi khi sửa, không tái dùng body trước đó.

4. **Cao về bằng chứng — collector chưa tự xác minh role ordinary user cho quyền owner-only.** Fixtures lấy actor/email từ protocol; replay chứng minh own inventory và creation nhưng không kiểm role admin/mechanic của actor. Trace quality kiểm entity/method/path, không kiểm role. Script independent_verify trong results/bola-recheck có kiểm role crapi-user/not crapi-admin riêng nhưng chưa tích hợp gate production. Không thể suy diễn mọi nonowner đều trái quyền nếu actor có quyền đặc biệt. Cần gate danh tính/role từ nguồn đã được xác thực, chỉ lưu bằng chứng tối thiểu, không đưa token/owner/label vào features.

5. **Vừa — hướng dẫn mặc định còn trỏ runner cũ.** README dòng 11 trỏ run_thesis_collection_v4.sh với manifest lịch sử, trong khi code đã đổi qua v4.4. Cần chuyển chỉ dẫn chính sang release hiện hành sau khi giải quyết các mục trên; không tái băm manifest lịch sử để giả khớp phiên bản.

## Đã kiểm

Hai bề mặt vehicle location và mechanic_report khớp hai challenge BOLA chính thức của OWASP crAPI: https://github.com/OWASP/crAPI/blob/develop/docs/challenges.md . Collector v4 dùng fixture owner có kiểm soát; đây là đo đối chứng quan hệ quyền, không phải toàn bộ chuỗi khám phá ID kiểu black-box.

Chạy 111 test thuộc collector v4, evidence/export, security remediation, callback, matched transport/features, pair session, collection quality, object authz và AB features: **107 qua, 4 skipped**. Test passing không phủ các khoảng trống tích hợp ở trên. Tính lịch và tái hiện record dùng offline, không tạo request BOLA mới, không thay policy/dataset/model.

Chưa kết luận dữ liệu cũ sai toàn bộ, chưa kết luận hệ thống đích đã vá BOLA, chưa chứng minh A+B > A. Ưu tiên tiếp theo: phiên v4 theo pair + fail fast/evidence transport chính xác + gate actor rights + thống nhất entrypoint, rồi kiểm cả own/foreign vehicle/report trên lab và build log/labels end-to-end bằng output mới.
