# Rà soát bổ sung code và hướng nghiên cứu — 15/11/2026

Kết luận: hướng tách nguồn HTTP/OPA và pilot own/foreign phù hợp để kiểm tra
các nhóm feature trang 5–6 đề cương. Chưa có cơ sở nói hết lỗi, hoàn thành đề
cương hay A+B chắc chắn hơn A. Pilot chỉ có 12 lượt BOLA, một workflow và bốn
actor; không đại diện cho 100 lượt độc lập/150 giờ nền.

## Hai chỗ còn hở được sửa thêm

1. Parser legacy dùng `opa_result == "true"`: nhãn `unknown` có thể thành False.
   Parser strict mới chỉ nhận đúng `true`/`false`; giá trị khác là unknown,
   vẫn giữ quyết định boolean gốc trong body nếu có. Chỉ patch trong invocation
   của pipeline mới, không đổi file/mô hình cũ.
2. Gate chưa kiểm lịch thực tế và tin cờ first-read. Nay yêu cầu timestamp hữu
   hạn, duration không âm, không chồng request, washout >=300 giây giữa episode;
   kiểm pause end-to-next-start lệch không quá max(5 giây, 25% pause dự kiến).
   Tái dựng first-read từ measurement ledger theo thời gian; bắt cả cờ lặp sai.
   Thiếu curl_exit không còn được coi mặc định thành công.

Schema hiện tại: `http-opa-separated-v2`. Hash và output mới riêng; queue trước
được hủy khi chưa phát traffic, ghi superseded.json. Manifest cũ là bản ghi
lịch sử, không còn xác thực source hiện tại; không dùng nó cho lần chạy mới.
Runner kiểm manifest mới cả trước và sau khi chờ benchmark cũ.

Kiểm chứng: 56 test qua trong ml-venv (21 test code-fix, 15 pilot v2, 12 v3,
8 A/B). Có fixture dựng dataset và parser OPA; chưa thay thế pilot live.

## Cơ sở nghiên cứu và diễn giải

- [OWASP BOLA](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/):
  người dùng có thể được phép gọi endpoint nhưng không được phép truy cập object.
  Vì vậy đối chứng cùng actor/endpoint, thay quan hệ quyền trên object là phù hợp.
- [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final): ZT hướng tới
  bảo vệ tài nguyên và xác thực/ủy quyền; không phải bảo đảm về PR-AUC của mô hình.
- [OPA External Data](https://www.openpolicyagent.org/docs/external-data): OPA
  hỗ trợ quyết định theo ngữ cảnh thông qua dữ liệu ngoài. Không nên lập luận
  policy tĩnh luôn không thể xử lý ownership.
- [BOLAZ, preprint](https://arxiv.org/abs/2507.02309): khai thác luồng sinh/tiêu
  thụ resource ID và ranh giới ủy quyền. Đây là hướng authorization-aware khác,
  không phải bằng chứng workload pair/cross-cloud sẽ cải thiện XGBoost hiện tại.
- [Arp et al., USENIX Security 2022](https://www.usenix.org/conference/usenixsecurity22/presentation/arp):
  sai lệch lấy mẫu, nhãn, spurious correlation và đánh giá có thể làm sai kết luận.

Suy luận cho hệ hiện tại: own/foreign có thể cùng chuỗi workload, cùng cloud,
cùng allow ở PDP nếu policy chỉ kiểm quyền endpoint. Khi đó B gốc có thể không
thêm tín hiệu phân biệt BOLA dù parser đúng. Không ép traffic/policy để tạo
B khác theo nhãn, không bỏ feature A mạnh để tạo gain. B quyền-object nếu bổ
sung phải thành nghiên cứu riêng với dữ liệu quyền có thẩm quyền, có trước
request, UNKNOWN khi thiếu và baseline rule-only; không đưa fixture owner/nhãn
của bộ sinh traffic vào feature.

## Những việc chưa được kiểm chứng

Pilot live phải qua ownership/response, truy vết và gate mới. So sánh B với A
mạnh, kiểm split theo thời gian/buffer và giữ matched pair cùng partition;
train/freeze mới, held-out variants, đối chứng âm, CI theo lượt, SHAP và shadow
là các bước tiếp theo. Chưa có pipeline train/deploy mặc định tương thích schema
mới; score legacy vẫn chỉ dùng model legacy. Chưa tuyên bố hoàn thành các bước
này hoặc tiêu chí nghiệm thu. Response hash ghi dấu nội dung đã kiểm trong
collector, không tự nó tái chứng minh nội dung/ownership khi chỉ có ledger.
