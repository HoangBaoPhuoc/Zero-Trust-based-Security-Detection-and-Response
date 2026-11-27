# Nhận định về giả thuyết nhóm B — 15/11/2026

Đọc lại đề cương PDF gốc, mục 5–7; policy Rego trong repo; script BOLA; các artifact development và bản kiểm chứng tái lập ngày 15/11. Đối chiếu OWASP, SPIFFE, NIST SP 800-228 và nghiên cứu BOLAZ. Phiên nghiên cứu này không đổi hệ thống, không đọc điểm mô hình trên dữ liệu xác nhận mới và không tạo thêm traffic.

## Ý kiến

Đề tài có giá trị về hệ thống và một câu hỏi nghiên cứu hợp lý. Tuy nhiên giả định nhóm B hiện chọn sẽ bổ sung đủ thông tin cho A để phát hiện BOLA có điểm yếu thực chất. Tôi nghiêng về sự chưa khớp giữa thông tin quan sát và loại tấn công là nút thắt chính của nhánh đã tách nguồn, hơn là kỳ vọng sửa bug hoặc đổi thuật toán sẽ giải quyết được. Đây là nhận định có căn cứ, chưa phải kết luận nhân quả hay bằng chứng B không bao giờ hữu ích.

Điểm cần xem lại trong đề cương là chuyển một giả thuyết chưa có pilot thuyết phục thành tiêu chí bắt buộc A+B vượt A có ý nghĩa thống kê. Mục 7 cho phép rà soát sau shadow; mọi thay đổi tiêu chí vẫn cần thống nhất với GVHD.

## Phân biệt ba vấn đề

1. **Lỗi hiện thực hóa có thật:** pipeline legacy trộn HTTP 401/403 với OPA deny và trộn nguồn thống kê A. Không được dùng kết quả đó để đại diện phép so sánh HTTP thuần với log Zero Trust.
2. **Sai cách tổ chức phép thử:** chọn B_workload_object làm primary rồi mô tả là tương đương B gốc. Đây là mở rộng cần báo riêng. Bản sửa đưa B_CORE làm primary, nhưng không thể đổi primary của đợt đã khóa hậu nghiệm.
3. **Giới hạn tín hiệu:** A/B đã tách nguồn từ trước, nhưng B vẫn chưa cải thiện có ý nghĩa. Booster, cột và ngưỡng A+B_core cũ trùng bản A+B_proposal mới ở cả hai scope. Vì vậy không thể quy toàn bộ kết quả chưa tốt cho hai lỗi trên.

## Cơ chế kỹ thuật

OWASP xác định BOLA là trường hợp người dùng được phép gọi endpoint nhưng không có quyền thực hiện hành động trên object cụ thể. SPIFFE/SPIRE cung cấp xác thực workload, không tự cung cấp quyền trên object của người dùng.

Ví dụ minh họa, không phải phép đo mới:

| Quan sát | Người dùng đọc xe được phép | Người dùng đọc xe không được phép |
|---|---|---|
| Workload nguồn | bff | bff |
| Workload đích | crapi-identity | crapi-identity |
| Phương thức, route chuẩn hóa | GET vehicle/{id}/location | GET vehicle/{id}/location |
| Quyết định ACL service-level | allow | allow |
| Ranh giới cloud | giống nhau | giống nhau |
| Quyền người dùng trên object | có | không |

`service_acl.rego` cho bff→identity GET `/identity/api` theo prefix; `crosscloud_crapi.rego` kiểm ACL và posture, không có phép tra quyền user–vehicle tương ứng. Điều này phù hợp chủ đích giữ lỗ hổng crAPI để thử phát hiện, nhưng làm quyết định allow không phản ánh đúng/sai ở mức object.

Suy luận: nếu hai trường hợp có cùng toàn bộ vector đặc trưng và lịch sử quan sát mà nhãn khác nhau, một mô hình chỉ nhận các đầu vào đó không thể phân biệt từng trường hợp. Chưa có chứng minh dữ liệu của đồ án thỏa điều kiện này hoàn toàn; ví dụ chỉ giải thích vì sao có nguy cơ thiếu thông tin.

Đếm danh tính đích/cặp gọi/cross-cloud có thể phù hợp hơn khi có bất thường ở đường gọi dịch vụ. Trong đề cương, lateral movement/BFLA lại thuộc phép thử chính sách, không phải đích kiểm tra ML. Đây là chỗ chưa khớp cần nhìn nhận, không phải lý do chuyển target để đạt điểm.

## Bằng chứng nội bộ và phạm vi

Nguồn: `results/ab-development-20261114/research-b-signal.json`, `results/research-options-20261115/observability-audit.json`, `results/proposal-ab-repair-20261115/development.json`.

- Tập selection same-user có 1.292 cửa sổ, 31 dương, chỉ 6 lượt dương độc lập. Không lấy 31 cửa sổ chồng lấn làm 31 thử nghiệm độc lập.
- Trong selection này, PDP deny count/rate bằng 0 trên toàn bộ dương BOLA. Cặp gọi mới và cặp cross-cloud mới bằng 0 ở cả hai lớp. Điều này không tự chứng minh parser sai.
- PDP-only PR-AUC 0,02462, gần base rate 0,02399. B-only PR-AUC 0,34685: B có tương quan với nhãn ở phép thử này nhưng chưa chứng minh thông tin bổ sung ngoài A.
- A+B_core không cứu thêm cửa sổ BOLA nào A bỏ sót; giảm được 1 false positive ở ngưỡng đã khóa. Có thể có ích ở một lát cắt, nhưng chưa đủ đóng góp thống kê theo tiêu chí.
- Bản tái lập: same-user A PR-AUC 0,9836; A+B gốc 0,9816; CI95 Δ [-0,0092; 0,0016]. User: A 0,9683; A+B 0,9696; CI vẫn chứa 0. Không bác bỏ hoàn toàn tác dụng B từ CI này.
- Chẩn đoán một khúc lịch sử có 37.569 request, 4 dạng graph. Method/route dự đoán graph đúng 99,2% trên route đã gặp, bao phủ 81,2% phần kiểm tra thời gian trong cùng khúc. Đây là dấu hiệu B có thể lặp thông tin HTTP, không phải chứng minh độc lập có điều kiện hay kết quả trên mọi khúc.
- Ở nhánh B mở rộng, một cột thiếu 90,48% ở nền và 3,23% ở dương. Cần kiểm đối chứng thiếu dữ liệu/route để phân biệt mô hình học quyền với học sự xuất hiện workflow. A mạnh đạt PR-AUC 1 trên tập development nhỏ, nên không còn dư địa cải thiện PR-AUC tại đó. Không suy số 1 này thành khả năng tổng quát hóa hoàn hảo.

## Điều nghiên cứu bên ngoài thực sự hỗ trợ

- OWASP yêu cầu kiểm quyền của người dùng trên object và hành động, không chỉ quyền gọi chức năng. Tài liệu crAPI có cả vehicle location và mechanic report BOLA.
- SPIFFE nêu rõ phạm vi authentication và tách authorization. NIST SP 800-228 phân biệt service identity và end-user identity, và chính sách dữ liệu cần dùng danh tính phù hợp.
- BOLAZ (preprint) theo data flow resource ID và ranh giới quyền trong workflow; không chứng minh bộ đếm SPIFFE/PDP của đồ án sẽ giúp XGBoost phát hiện BOLA. Không chuyển số đo của nghiên cứu đó thành lời bảo đảm cho hệ thống này.
- Nghiên cứu Arp et al. cảnh báo thiên lệch dữ liệu và đánh giá có thể tạo kết quả/diễn giải sai. Thu thêm dữ liệu cùng cơ chế có thể thu hẹp CI nhưng không tự thêm ngữ nghĩa quyền còn thiếu.

## Khuyến nghị có thứ tự

1. Hoàn tất và báo đầy đủ đợt đang thu theo protocol gốc. B gốc, B mở rộng, A mạnh và baseline có tên/phạm vi riêng; không đổi ngưỡng hoặc chọn lại primary sau kết quả.
2. Trước một campaign dài khác, pilot nhỏ các cặp benign/BOLA trên cùng tài khoản và workflow: đọc object được phép lần đầu, người dùng hợp lệ đọc nhiều object, tấn công ít object và chậm. Kiểm quyền thật bằng nguồn độc lập; không dùng HTTP 200 đơn lẻ làm ground truth.
3. Bổ sung workflow mechanic report có sẵn trong crAPI để kiểm tính tổng quát, nhưng không hứa graph của workflow mới sẽ phân biệt attack. Kiểm ngay B có biến thiên còn lại khi đã đối chứng method/route, số request/object và lịch sử HTTP.
4. Nếu B vẫn không có thông tin bổ sung, trao đổi GVHD về hai lựa chọn: (a) giữ nguồn log, báo giới hạn và điều kiện B hữu ích, điều chỉnh nghiệm thu; (b) mở rộng dữ liệu quyền user–object–action/workflow có nguồn đáng tin, định nghĩa UNKNOWN khi thiếu bằng chứng. Lựa chọn (b) là mở rộng thiết kế cần thống nhất.
5. Khi có quyền object đầy đủ, so với một luật quyền đơn giản. Nếu luật đã giải bài toán, không ghi công cho ML và không biến bảng ownership/nhãn oracle thành feature hậu nghiệm.

Tôi không ưu tiên đổi XGBoost thành GNN/Transformer hay tiếp tục tìm B để tăng chênh lệch trên cùng tập cũ trước khi xong pilot thông tin. Giữ hạ tầng và pipeline hiện có; xem lại giả định B và tiêu chí nghiên cứu bằng bằng chứng.

## Nguồn

- Đề cương: `/home/usr_23520414_gm_uit_edu_vn/DeCuongChiTiet_KLTN_ZTA.pdf`, trang 5–7.
- OWASP API1:2023: https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/
- SPIFFE/SPIRE comparisons: https://spiffe.io/docs/latest/spire-about/comparisons/
- NIST SP 800-228 upd1: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-228-upd1.pdf
- OWASP crAPI challenge solutions: https://github.com/OWASP/crAPI/blob/develop/docs/challengeSolutions.md
- BOLAZ preprint v2: https://arxiv.org/abs/2507.02309v2
- Arp et al., USENIX Security 2022: https://www.usenix.org/conference/usenixsecurity22/presentation/arp

## Cập nhật sau audit trực tiếp thiết kế thu dữ liệu

Audit mới trên 21 khúc development xác nhận pool attack có 772 request location attack nhưng không có location benign; 44.831 request đọc post benign bị loại khỏi object count. Vì vậy phải ưu tiên giải quyết thiếu đối chứng workflow và định nghĩa object trước khi quy nút thắt chính cho giới hạn tín hiệu B. Xem `RA-SOAT-THIET-KE-THU-DU-LIEU-2026-11-15.md` và `results/collection-design-audit-20261115/`. Nhận định về thiếu thông tin quyền vẫn là khả năng cần kiểm, không là nguyên nhân đã chứng minh.
