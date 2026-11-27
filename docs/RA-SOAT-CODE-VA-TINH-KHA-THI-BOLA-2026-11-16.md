# Rà soát code hiện tại và tính khả thi BOLA / A+B — 16/11/2026

## Kết luận

Đề tài BOLA trên hệ microservices Zero Trust khả thi về xây dựng hệ thống và nghiên cứu thực nghiệm. Tuy nhiên, code hiện tại chưa đủ để nghiệm thu; B_CORE không có bằng chứng đóng góp bổ sung trên pilot được kiểm, còn B_PLUS có tín hiệu development đáng khảo sát nhưng chưa được nối thống nhất vào pipeline mới. Không có cơ sở hứa chắc đạt A+B > A với CI95 dương.

Đây là rà soát độc lập theo code đang có và PDF đề cương, không phải tiếp tục giả định trạng thái từ báo cáo trước. Không sửa code ứng dụng/policy, không train lại/chọn model hay chạy campaign mới trong lượt này. Các lỗi nêu dưới vẫn mở. Test và phản ví dụ chạy offline; chỉ đọc deployment/hash BFF trên lab.

## Phạm vi và kiểm chứng

- Đọc PDF `DeCuongChiTiet_KLTN_ZTA.pdf`, đặc biệt trang 2–3 và 5–7.
- Đọc source feature contract, collector/correlation, executor/acceptance, scorer và nhánh object-authz; đối chiếu protocol/tài liệu hiện tại.
- Chạy toàn bộ unittest: **194 test, 4 skipped, không lỗi** (190 test thực thi thành công). Bốn test bỏ qua thuộc tích hợp B_authz đang parked; không coi đó là triển khai thành công.
- Manifest `REMEDIATION-V4-1-2026-11-16.sha256` kiểm khớp. Manifest khớp chỉ xác nhận phiên bản file, không chứng minh thiết kế đúng.
- Phản ví dụ tái hiện bằng `results/current-feasibility-review-20261116/reproduce_review.py`. Các record/clock/model ở phản ví dụ là tổng hợp, không phải tấn công trên lab.

## Phát hiện code và thiết kế còn mở

### R01 — P0: acceptance có thể chấp nhận lịch bị dừng sớm

`ml/confirmation_executor.py:150` kiểm số unit verified tối thiểu, nhưng không yêu cầu mọi unit đã khóa có terminal record và không yêu cầu end event hợp lệ. `not_run_units` chỉ được báo, không thành lỗi.

Phản ví dụ đã chạy: freeze **110 unit**, giữ nguyên chuỗi hash của **100 unit đầu**, xóa phần còn lại gồm end event. Kết quả **passed=True**, 10 unit chưa chạy. Chuỗi hash nội bộ không phát hiện việc bỏ phần đuôi nếu thiếu một mốc cuối được kiểm độc lập. Đây không phải bằng chứng dừng sớm đã xảy ra trên campaign thật; nó chứng minh gate hiện tại có thể cho qua.

Cần: đối soát đủ scheduled unit, end event và thời điểm kết thúc theo stopping rule; phân biệt unit lỗi/overrun/missed đã ghi rõ với unit bị bỏ khỏi ledger; mọi trường hợp thiếu phải fail hoặc có exclusion đã khóa trước. Có terminal status cho mọi unit không có nghĩa ép tất cả phải thành công.

### R02 — P0: định nghĩa B trong protocol và pipeline không thống nhất

`docs/PREREGISTRATION-B-2026-11-16.md` đặt H1 lên **A+B_PLUS**, nhưng `ml/http_experiment_data.py:20` chỉ có A, A+B_CORE, A_strong, A_strong+B_CORE. Scorer mới dùng chính schema/bundle này. B_PLUS/`ib_*` tồn tại ở nhánh exploratory `b_direction_features.py` và `slowdrip_evaluation.py`, không nằm trong recipe chính hiện tại.

Ngoài ra, A_strong của nhánh slow-drip là CTX + hai HTTP control; A_strong của pipeline mới là 13 HTTP history/route controls. Hai tên giống nhau không đồng nghĩa cùng bộ đặc trưng. Không được chuyển nguyên kết quả legacy sang claim cho release mới.

Cần chốt một hợp đồng duy nhất về nguồn, cột, đơn vị đếm, history, deadline và recipe; sinh cùng feature cho offline/online; giữ B_CORE và B_PLUS là hai cấu hình tên riêng. `HUONG-B-THEO-DE-CUONG...` và preregistration hiện cũng mô tả primary khác nhau. Không thể giải quyết bằng đổi nhãn tên model.

### R03 — P1: confirmation không bắt buộc đủ unit xuất hiện trong dataset đánh giá

`confirmation_executor.py:256` từ chối episode/pair ngoài acceptance, nhưng chiều ngược lại chỉ ghi `verified_units_absent_from_dataset` tại dòng 270. Có thể acceptance đếm nhiều unit mà dataset dùng đánh giá đã bỏ một số unit.

Cần: ánh xạ unit → episode → window qua QA; báo lý do và độ phủ cho mọi unit; không dùng số unit của ledger làm số unit thực sự được đánh giá. Thiếu unit phải được xử lý bằng quy tắc exclusion cố định và kiểm lại cỡ mẫu cuối, không chỉ ghi con số phụ.

### R04 — P1: shadow có thể bỏ qua cửa sổ khi polling chậm

`online_shadow_v4.py:179` chỉ chọn window_end mới nhất sau mỗi poll. Không có cursor để đi qua toàn bộ lưới 60 giây chưa xử lý.

Phản ví dụ theo đúng phép tính source: hai lần quan sát ở 10020.1 và 10200.1, delay=30, chỉ chọn end 9960 và 10140; bỏ end **10020 và 10080**. Khi poll lỗi, vòng chính cũng chưa có trạng thái retry/gap vận hành rõ ràng.

Cần: cursor bền, xử lý từng deadline đã qua bằng snapshot as-of tương ứng; ghi cửa sổ thiếu dữ liệu/ineligible và lý do; late arrival không được hồi tố sửa feature tại deadline. Tính exposure/FPR/recall trên lịch đầy đủ, không chỉ trên cửa sổ tình cờ có score. Bắt kịp window không có nghĩa dùng log đến muộn làm dữ liệu đã sẵn ở quá khứ.

### R05 — P2, nhánh đang parked: kiểm nguồn B_authz quá rộng

`object_authz_features.py:43` tin mọi principal SPIFFE có phần cuối `/bff`. Phản ví dụ đã chạy: cả `spiffe://ztlab.local/aws/bff` và `spiffe://untrusted.example/other/bff` đều được tin. Extractor còn không kiểm destination/backend và action/resource phù hợp trước khi nhận attribute.

Cần exact allowlist principal/trust domain, hop đích và loại resource/action; từ chối các quyết định mâu thuẫn cho cùng request. **Đây là lỗi của extractor nhánh thử nghiệm, không phải bằng chứng có thể giả SPIFFE để vượt mesh live.**

### R06 — P2, nhánh đang parked: evaluator thiếu guard temporal split

`object_authz_experiment.evaluate` không gọi các guard split/duplicate/pair/variant như main pipeline. Đã chạy cùng một bảng tổng hợp 280 dòng cho fit, calibration, test: hàm vẫn trả report.

Cần guard tái sử dụng entity/window, ordering/buffer, pair và variant; giữ threshold từ calibration negative. Phát hiện này không đồng nghĩa `bola_experiment.develop` có cùng lỗi: main pipeline có guard riêng.

### Tình trạng B_authz cần hiểu đúng

`services/bff/object_authz.py` và extractor/evaluator là nhánh prototype. Tích hợp BFF được cất ở `docs/B-AUTHZ-BFF-INTEGRATION.patch`, không áp dụng trong main hiện tại; bốn integration test chủ động skip. Tài liệu có phần trạng thái cuối nói rõ parked. Việc chưa nối main ở đây là quyết định hiện hành, không phải một tính năng đã chạy nhưng tự hỏng. Không được trình bày header object-authz như nguồn live đang dùng để đạt tiêu chí.

Các giới hạn đã biết vẫn phải nghiệm thu riêng: adapter executor live, background đa workflow có ledger/scenario_mix/QA thật, >=100 unit được đánh giá độc lập, >=150h nền, admin-positive, stall-deadline test, coverage toàn hệ thống và phép đo overhead đúng thiết kế. Không chạy lại những phép thử hạ tầng đó trong lượt này.

## Zero Trust có giúp chống BOLA không?

**Có, nếu quyết định truy cập xét đúng subject–object–action và quyền hợp lệ của tài nguyên.** NIST không định nghĩa Zero Trust chỉ là workload mTLS hay service graph. [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final) đặt trọng tâm vào tài nguyên và quyết định xác thực/ủy quyền, không cấp niềm tin chỉ vì vị trí mạng.

[OWASP API1:2023](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/) phân biệt quyền gọi endpoint với quyền thao tác trên object; endpoint nhận ID cần kiểm quyền trên object. Do đó, người dùng được gọi chức năng nhưng bị object policy từ chối vẫn là một nỗ lực BOLA bị chặn, không biến thành BFLA. Không chính xác nếu diễn đạt rằng thêm quyền object vào PDP làm vấn đề “không còn BOLA”.

[OPA external data](https://www.openpolicyagent.org/docs/external-data) mô tả đưa metadata như chủ sở hữu tài nguyên vào input; OPA không phải nguồn sự thật cho quyền. Một policy có thể giữ nguyên quy tắc còn dữ liệu quyền thay đổi. Câu trong đề cương “chính sách tĩnh không có khả năng hiểu ngữ cảnh” cần giới hạn thành **policy hiện tại chỉ có thông tin workload/function và không được cấp ngữ cảnh quyền đối tượng**. Đây là giả định của thí nghiệm, không phải hạn chế phổ quát của OPA hay Zero Trust.

B_CORE chỉ là một tập đặc trưng lấy từ một phần triển khai Zero Trust, không đại diện toàn bộ khả năng của kiến trúc. Nguồn quyền độc lập sẵn trước request không tự động là label leakage; song nếu luật phân quyền đã giải quyết hết thì phải chứng minh ML thêm giá trị gì.

## Nguồn nghiên cứu/hệ thống khác và bài học

| Nguồn sơ cấp | Điều thực sự hỗ trợ | Không được suy ra |
|---|---|---|
| [OWASP BOLA](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/) | Kiểm quyền từng object/action, tách BOLA/BFLA | JWT đúng hoặc function được phép là đủ |
| [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final) | Bảo vệ tài nguyên với quyết định có chính sách | mTLS/workload identity tự biết object owner |
| [Google Zanzibar, USENIX ATC 2019](https://research.google/pubs/zanzibar-googles-consistent-global-authorization-system/) và [OpenFGA concepts](https://openfga.dev/docs/authorization-concepts) | Quyền gắn user–resource, mô hình quan hệ và tính nhất quán | Đếm service đích thay thế quyền tài nguyên |
| [BolaRay, ACM CCS 2024](https://leehaofeng.github.io/papers/2024-BolaRay.pdf) | Suy ra mô hình phân quyền từ SQL/code, kiểm thiếu authorization | Đây là classifier runtime A+B như đề tài |
| [BOLAZ, preprint 2025](https://arxiv.org/abs/2507.02309) | Zero Trust có thể bảo vệ BOLA bằng phân tích luồng resource ID và ranh giới authorization | B_CORE dạng graph count chắc có incremental gain |
| [OpenAPI/colored Petri nets, IJIS 2025](https://link.springer.com/article/10.1007/s10207-024-00970-5) | Trace và mô hình ngữ nghĩa có thể nhận diện vi phạm truy cập | Accuracy ở case study tương đương recall 80% tại FPR 1% |
| [F5 runtime API detection, tài liệu nhà cung cấp](https://docs.cloud.f5.com/docs-v2/web-app-and-api-protection/concepts/owasp-api-security) | BOLA detection dựa quan hệ identity–resource và học hành vi, cần learning period | Tuyên bố sản phẩm chứng minh hiệu năng của dataset đề tài |
| [Arp et al., USENIX Security 2022](https://www.usenix.org/conference/usenixsecurity22/presentation/arp) và [TESSERACT, 2019](https://www.usenix.org/conference/usenixsecurity19/presentation/pendlebury) | Kiểm bias, leakage, thời gian và điều kiện deployment | Chúng nghiên cứu trực tiếp BOLA hoặc bảo đảm model bất kỳ đạt tiêu chí |

Nguồn mới [Cross-Evidence Authorization State Learning, preprint 31/10/2026](https://arxiv.org/abs/2611.00738) cũng nhắm runtime BOLA bằng trạng thái quyền và provenance. Nhưng abstract chỉ báo benchmark tổng hợp; FPR 33,65%, nên không lấy recall 100% của nghiên cứu đó để hứa ngưỡng FPR 1% cho đề tài. Đây là tín hiệu hướng nghiên cứu có thật, không phải bằng chứng đã giải xong bài toán.

Không tìm thấy trong các nguồn đã kiểm một bằng chứng trực tiếp rằng đúng 7 cột B_CORE của repo sẽ giúp XGBoost phát hiện BOLA trên crAPI như tiêu chí đề cương. Đây là kết luận về tập nguồn đã khảo sát, không phải khẳng định không có công trình nào trên thế giới.

## B hiện tại: phân biệt ba hướng

| Hướng | Đánh giá hiện có | Kết luận |
|---|---|---|
| B_CORE: workload pair, deny, cross-cloud | 7/7 cột hằng trên 159 cửa sổ pilot (80 benign, 79 attack); nhánh slow-drip cũ không vượt A ở ba mốc | Bám định nghĩa trang 6, nhưng hiện thiếu cơ sở kỳ vọng đạt gain |
| B_PLUS: B_CORE + workload–object interactions | Development slow-drip có gain so với A; so với A_strong nhỏ và không nhất quán; chưa tích hợp vào schema mới | Ứng viên đáng khảo sát nhất khi giữ hướng log/ML, cần chốt phạm vi và phép đối chứng |
| B_AUTHZ: quyền object sẵn trước request | Có cơ sở chống BOLA; prototype parked, chưa là nguồn hiện hành; luật có thể đã giải bài toán | Thay giả định PDP không có quyền object, phải đặt tên nhánh và điều chỉnh đề cương; không tự nhận là đóng góp ML |

Hằng số B không thêm thông tin biến thiên giữa mẫu trên cohort đó. Điều này không chứng minh mọi B tương lai vô dụng hoặc buộc mọi model hữu hạn cho cùng điểm số: thuật toán/ngẫu nhiên vẫn có thể đổi kết quả mà không có thông tin mới.

## Kết quả B_PLUS đáng chú ý nhưng chưa đủ nghiệm thu

Nguồn: `results/slowdrip-eval-20261116/report.json`, đã đọc số thực tế, không train/chọn lại trong lượt này.

| Mốc slow-drip | Số run dương | PR-AUC A | PR-AUC A+B_CORE | PR-AUC A+B_PLUS | FPR A+B_PLUS |
|---|---:|---:|---:|---:|---:|
| primary | 9 | 0,6362 | 0,6143 | 0,8910 | **1,4907%** |
| earlier | 13 | 0,4556 | 0,4550 | 0,8925 | 0,8473% |
| middle | 10 | 0,6355 | 0,6299 | 0,9342 | 0,9003% |

Ở primary, recall A+B_PLUS = 0,9223, nhưng đó là điểm vận hành có FPR 1,4907%; không được ghi thành recall 92,23% tại FPR 1%. Chênh PR-AUC với A có CI95 [0,1357; 0,4098]; với A_strong có CI [0,00177; 0,03051]. Ở middle, CI so với A_strong chứa 0: [-0,01135; 0,01875].

Các mốc là các lát dữ liệu lịch sử có thể chồng lấn, không phải ba lần xác nhận độc lập. Holdout đã xem, recipe/so sánh đã thăm dò nhiều lần; CI nominal chưa giải quyết việc chọn sau quan sát. Số run dương mỗi mốc thấp hơn 100 và chưa chứng minh độc lập. Nguồn cũ chưa xác lập arrival-time availability; A_strong khác pipeline mới. Vì vậy đây là lý do thử một pilot mới có kiểm soát, không phải kết quả nghiệm thu.

## Làm đúng đề cương có ổn không?

Các phần triển khai hạ tầng, thu dữ liệu kiểm soát, phát hiện hành vi và evidence shadow đều khả thi. Phần rủi ro là lời hứa **B gốc phải giúp A+B vượt A có ý nghĩa thống kê**. Trang 2–3 viện dẫn sự thay đổi chuỗi gọi, nhưng một BOLA đổi object trên cùng endpoint có thể giữ nguyên toàn bộ chuỗi workload và quyết định function-level. Cần chứng minh có biến thiên liên quan đến hành vi, không chỉ thu thêm nhiều giờ cùng một flow.

Trang 6 yêu cầu meaningful improvement để xác lập đóng góp; trang 6–7 cũng đặt tiêu chí nghiệm thu dương. Một kết quả âm vẫn có giá trị khoa học, nhưng không tự động được hiểu là đã đạt tiêu chí nghiệm thu. Mục 7 cho phép rà soát sau shadow; không coi đó là quyền tự ý đổi tiêu chí sau khi xem confirmation.

Lộ trình nên chốt:

1. Sửa R01–R04 và đồng nhất recipe trước khi freeze/thu dài. Hoàn thiện adapter live và QA nền. Giữ số phiên bản, dataset cũ riêng.
2. Nếu giữ nguyên định nghĩa trang 6, báo A+B_CORE như giả thuyết có thể thất bại; xác nhận với GVHD cách nghiệm thu kết quả âm. Không hứa positive gain.
3. Nếu cần một hướng ML có triển vọng gain, chốt B_PLUS là mở rộng rõ tên trong đề cương trước confirmation; vẫn báo CORE, A đầy đủ và A_strong. Không lấy việc “đều xuất phát từ OPA log” làm bằng chứng thông tin chỉ Zero Trust mới có.
4. Kiểm B_PLUS có còn lợi thế sau HTTP-only controls có cùng history/deadline và mức chi tiết tương đương. Không cố ý làm A yếu, tạo benign/attack khác service, trộn BFLA vào nhãn BOLA hoặc thêm marker lớp vào feature.
5. Khóa holdout mới, seed/recipe/threshold rule, sampling/reset/exclusion và đơn vị bootstrap trước dữ liệu. Giữ matched pair cùng partition, buffer phù hợp history; đếm run/unit thật, không coi các cửa sổ chồng lấn độc lập.
6. Nếu chỉ muốn Zero Trust chống BOLA trực tiếp, resource-aware policy là hướng đúng, nhưng khi đó đánh giá kiểm soát quyền và latency riêng; ML cần một câu hỏi bổ sung thực sự. Không ép kết quả rule thành thành tích XGBoost.

Điểm cần mang trao đổi với GVHD: định nghĩa B chính; cách nghiệm thu nếu CORE không cải thiện; có cho phép B_PLUS hoặc B_AUTHZ không; phạm vi “100% nội bộ” có gồm datastore/SMTP; cách đo overhead 20ms. Đây là chốt tiêu chí học thuật, không phải lời giải thay thế bằng tuning model.
