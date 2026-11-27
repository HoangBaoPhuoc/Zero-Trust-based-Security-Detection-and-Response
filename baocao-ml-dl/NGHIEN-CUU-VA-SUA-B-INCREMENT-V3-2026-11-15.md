# Nghiên cứu và sửa phép kiểm đóng góp B — 15/11/2026

## Mục tiêu và kết luận có thể rút ra

Tìm thông tin B thực sự bổ sung ngoài HTTP A; không bảo đảm trước A+B thắng A. Mọi cấu hình phải giữ đầy đủ A, dữ liệu xác nhận độc lập, baseline và kết quả âm. Không dùng B-only workload/attack marker hoặc đổi traffic sau khi xem test để ép chênh lệch.

Các thay đổi đã triển khai nằm ở v3 riêng, không sửa mã/nhãn của đợt BOLA 32 giờ đã khóa. Pilot v2 đang chờ chưa có traffic sẽ được thay bằng v3 đã kiểm thử; dấu vết v2 giữ lại.

## Tài liệu đã đọc và tác động tới thiết kế

1. **NIST SP 800-228 upd1**, mục 2.2 và REC-API-20: quyền người dùng trên resource phải dựa trên thông tin user/resource/permission phù hợp ở thời điểm request. Danh tính dịch vụ không tự thay quyền object. Từ đó tách B gốc (workload/PDP/cross-cloud) với phần mở rộng quyền object, không gọi chúng tương đương.
   https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-228-upd1.pdf
2. **BOLAZ, preprint 2025**: phân tích luồng resource ID và ranh giới ủy quyền trong workflow. Gợi ý kiểm ngữ cảnh quyền thực thay vì chỉ thêm bộ đếm cạnh. Đây không phải thí nghiệm XGBoost trên log của đồ án, không dùng số đo của nó làm bảo đảm.
   https://arxiv.org/abs/2507.02309v2
3. **BolaRay, CCS 2024**: suy mô hình quyền từ quan hệ database và phân tích mã. Có giả định và giới hạn riêng; đặc biệt không bao phủ SELECT để phát hiện rò rỉ dữ liệu. Không sao chép kết luận sang vehicle-location read BOLA.
   https://leehaofeng.github.io/papers/2024-BolaRay.pdf
4. **Links2CPN, IJIS 2025**: mô hình workflow từ OpenAPI và kiểm trace thực thi. Hữu ích để thiết kế đối chứng cùng workflow; vẫn cần đặc tả/quy tắc phù hợp.
   https://link.springer.com/article/10.1007/s10207-024-00970-5
5. **Cross-Evidence Authorization State Learning, preprint 31/10/2026**: giữ trạng thái bằng chứng quyền, nguồn gốc, hết hạn và thu hồi; không coi request thành công là tự cấp quyền. Đánh giá của bài dùng benchmark synthetic, chưa chứng minh hiệu quả trên crAPI thật. Áp dụng ở đây chỉ là kiểm available_at, UNKNOWN và ưu tiên complete-policy/thu hồi trong nhánh thử nghiệm riêng.
   https://arxiv.org/abs/2611.00738
6. **OPA Decision Logs**: input/result và thông tin policy có thể phục vụ audit, nhưng log có thể bị masking/drop/rate-limit. Cần gate độ phủ thay vì coi không có deny là bằng chứng allow/quyền hợp lệ.
   https://www.openpolicyagent.org/docs/management-decision-logs

## Sửa pilot v3

- Dùng 4 actor có xe thật, cùng actor có cả own và foreign location reads.
- First-direct-read: pace được random/cân bằng giữa actor, 2 actor burst và2 actor slow; cả hai arm của một actor giữ cùng pace và tính mới.
- Previously-read: cả4 actor đều chạy burst và slow trên các object đã đọc trước đó.
- Có đủ4 tổ hợp familiarity×pace trong pilot; không còn đồng nhất “mới=burst, cũ=slow”. First-read chưa giao chéo đầy đủ từng actor vì mỗi actor chỉ có một xe riêng; chỉ so sánh cùng pair, và báo giới hạn giữa actor.
- 24 episode =12 benign +12 BOLA, 96 request đo. Kế thừa probe correlation, xác minh response/owner, gap/window, parser public ID và quality gate v2. Pilot không phải dữ liệu nghiệm thu 100 lượt/150 giờ.
- `tests/matched_bola_v3.py`, `docs/MATCHED-BOLA-V3-2026-11-15.json`, `scripts/run_matched_bola_v3.sh`.

## Kiểm tra B trước campaign dài

`ml/b_observability_gate.py` kiểm đủ cửa sổ từng episode, cặp có đủ hai nhãn, độ đầy đủ B và phân bố joint/marginal của B gốc trong từng cặp. Dùng phân bố toàn bộ vector, không chỉ median để tránh bỏ sót phương sai.

- Không khác biệt B trong các cặp: báo NO_PAIRED_B_SEPARATION_OBSERVED; chưa có lý do kỳ vọng thu thêm cùng kiểu hoặc đổi sang mạng lớn tự tạo thêm thông tin.
- Có khác biệt: báo B_VARIATION_REQUIRES_HTTP_CONTROL; chưa chứng minh phần khác không phải route/timing/missingness hoặc thông tin A đã có.
- Không đủ dữ liệu: BLOCKED_DATA_QUALITY, không suy điểm mô hình.
- Không trạng thái nào tự khẳng định A+B>A hoặc tự mở campaign dài. Phân bố episode không giữ thứ tự thời gian nên vẫn là chẩn đoán, không phải chứng minh độc lập thông tin toàn cục.

## Nhánh B mở rộng có ngữ cảnh quyền

`ml/authorization_evidence_v3.py` là xử lý offline optional, **không phải exporter đang chạy**:

- Chỉ chấp nhận loại nguồn và publisher được đăng ký; pipeline thu xác thực phải bảo đảm nguồn thật. Chuỗi SPIFFE trong JSON không tự chứng minh danh tính.
- observed_at ≤ available_at ≤ thời điểm request; bằng chứng đến muộn không được dùng ngược thời gian.
- Quyền từ owner endpoint/creation chỉ chứng minh grant dương; người khác vẫn UNKNOWN, không tự DENY.
- DENY đòi complete policy từ authority đúng nguồn, đúng action, còn hạn và có version. Partial ownership mới hơn không ghi đè một complete policy hiện hành đã thu hồi quyền.
- Thiếu bằng chứng: feature là null và gate chưa đạt; không biến UNKNOWN thành0/allow/deny.
- Không nhận label, expected_decision, victims_used, pair/episode/phase từ fixture/attack ledger làm evidence hoặc query.
- Bắt buộc baseline luật quyền độc lập và A cộng cùng nguồn quyền. Nếu luật đã giải bài toán thì đóng góp là nguồn quyền/chính sách, không ghi công cho ML.

Nguồn authority xác thực **chưa được kết nối**. Không dùng `fixtures-offline.json` của pilot để lấp chỗ trống. Nhánh này mở rộng thiết kế ban đầu, cần trình bày với GVHD trước khi coi là đóng góp chính.

## Phép đánh giá đã khóa cách diễn giải

`docs/B-INCREMENT-EVALUATION-V3-2026-11-15.json`: báo A base và HTTP mạnh với route/object history; B gốc là thí nghiệm chính, B mở rộng riêng; ngưỡng chỉ chọn trên calibration; giữ nguyên matched pair trong một partition; buffer dài hơn lịch sử; bootstrap theo cặp và block thời gian; biến thể dành test; đối chứng âm và missingness; báo mọi cấu hình. Chưa có power estimate nên không bảo đảm số lượt bất kỳ sẽ cho CI dương.

## Kiểm chứng bổ sung trên dữ liệu cũ

Đã chạy `ml/research_http_object_fix_v3.py`: khôi phục ID bài đăng trong A, tính lại3 cột object và bổ sung đối chứng HTTP object history. B, nhãn, split, params giữ nguyên, không fit dương holdout, không đọc xác nhận mới. Bảng/metrics ở `results/http-object-fix-v3-20261115/`.

Đây là kiểm nguyên nhân do định nghĩa HTTP, không sửa được việc pool attack thiếu own-location benign trong lịch sử. Không được dùng một cải thiện trên base A để bỏ đối chứng HTTP mạnh, hoặc biến kết quả development thành xác nhận.

## Phần chưa thể tuyên bố hoàn thành

Chưa có pilot v3 live, chưa có B authority producer, chưa có model/ngưỡng khóa cho campaign dài mới và chưa có kết quả xác nhận A+B>A. Việc thực hiện đúng hơn làm kết luận đáng tin hơn; không biến giả thuyết thành kết quả được bảo đảm.

## Kết quả chạy lại thực tế của bản sửa HTTP

| Scope | A base PR-AUC | A base+B core | CI95 Δ | A object history | A object history+B core |
|---|---:|---:|---|---:|---:|
| same-user | 0,8455 | 0,8848 | [0; 0,1045] | 1,0000 | 1,0000 |
| user | 0,8243 | 0,8420 | [0; 0,0457] | 1,0000 | 1,0000 |

Same-user recall A base+B =77,42%, chưa đạt80%; FPR0,2379%. CI B vượt object-history control =[-0;0] ở cả hai scope. Không bỏ A object history để chỉ báo một baseline có điểm thấp. Sửa HTTP definition đã làm thay đổi phép đo, chưa giải quyết được dữ liệu thiếu own-location benign, và chưa chứng minh CI dương trên xác nhận.

Kiểm thử: 27 tests v2/v3 qua, bao gồm mô phỏng toàn pilot v3 (96 request), cân bằng pace/familiarity, exact request-ID join, public IDs, complete-pair gate, B distributions cùng median, delayed evidence và revocation/UNKNOWN. Không dùng số đo từ fake transport để tuyên bố hiệu quả ngoài thực tế.
