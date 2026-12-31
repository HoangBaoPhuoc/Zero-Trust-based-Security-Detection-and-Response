from pathlib import Path
import sys,json
sys.path.insert(0,'/tmp/kltn-docx-libs')
from docx import Document
from docx.shared import Pt, Inches
root=Path('results/research-options-20261115')
audit=json.loads((root/'observability-audit.json').read_text())
doc=Document()
sec=doc.sections[0];sec.top_margin=sec.bottom_margin=Inches(.75)
style=doc.styles['Normal'];style.font.name='Calibri';style.font.size=Pt(11)
doc.add_heading('Nghiên cứu hướng đáp ứng đề cương KLTN',0)
doc.add_paragraph('Ngày 15/11/2026 • Đối chiếu đề cương gốc, mã nguồn, kết quả phát triển và tài liệu gốc. Không thay đổi đợt xác nhận đang chạy.')
def h(t):doc.add_heading(t,1)
def p(t):doc.add_paragraph(t)
def table(headers,rows):
 t=doc.add_table(rows=1, cols=len(headers));t.style='Light Shading Accent 1'
 for c,v in zip(t.rows[0].cells,headers):c.text=v
 for row in rows:
  for c,v in zip(t.add_row().cells,row):c.text=str(v)
h('1. Kết luận và quyết định đề xuất')
p('Vẫn còn các hướng hợp lý, nhưng chưa có cơ sở hứa sẽ đạt A+B>A. Nút thắt hiện tại là khả năng quan sát quyền truy cập đối tượng: danh tính workload và quyết định cho phép theo service/role có thể giống nhau giữa truy cập hợp lệ và BOLA. Đổi model không tự tạo ra thông tin còn thiếu.')
p('Ưu tiên: hoàn tất xác nhận 32 giờ; bổ sung đánh giá từ đầu ra đã khóa; kiểm chứng cơ chế thông tin của B bằng đối chứng HTTP tương đương; sau đó pilot workflow mechanic report và nền hợp lệ nhiều object. Nếu vẫn không có tín hiệu riêng, đề xuất với GVHD mở rộng sang ngữ cảnh quyền object hoặc điều chỉnh tuyên bố đóng góp. Không đổi tiêu chí sau khi xem kết quả rồi giữ tên xác nhận cũ.')
h('2. Tiêu chí thực sự của đề cương')
p('Nguồn: ~/DeCuongChiTiet_KLTN_ZTA.pdf, trang 5–7. ML tập trung BOLA; BFLA và lateral movement là phép thử chính sách. Danh tính bị chiếm dụng ngoài phạm vi ML. XGBoost là mô hình chính; cửa sổ 300 giây, bước 60 giây. A phải có HTTP và quan hệ user–object; B gồm danh tính workload, cặp gọi, PDP deny và cross-cloud từ SPIFFE.')
table(['Nhóm','Điều kiện phải chứng minh'],[
('Dữ liệu','≥150 giờ nền và ≥100 lượt độc lập; kiểm tra chất lượng và khả năng tái lập. 154,17 giờ khúc đã kiểm đếm không tự chứng minh toàn bộ nền đã được xác nhận là lành tính.'),
('Mô hình','Recall BOLA ≥0,80 tại FPR 1%; A+B vượt cả A và baseline luật ngưỡng, CI bootstrap 95% của ΔPR-AUC dương.'),
('Tổng quát hóa','Recall ≥70% trên biến thể không có trong train; đối chứng âm PR-AUC gần base rate.'),
('Vận hành','Shadow đo báo nhầm thực tế; scorer song song không chặn; overhead nội cụm p99 ≤20ms, cross-cloud báo riêng.'),
('Hạ tầng','100% lời gọi nội bộ thuộc phạm vi nghiệm thu có mTLS/SPIFFE và qua PDP; các ca posture xấu phải bị chặn tại PDP theo câu chữ gốc.'),
])
p('Đợt 40 lượt mới là phần xác nhận bổ sung sau bộ dữ liệu cũ, không thay yêu cầu ≥100 lượt tổng thể. 40 lượt cũng không bảo đảm CI đủ hẹp. Chỉ có một cấu hình A+B và một vài số điểm tốt chưa đủ nghiệm thu toàn bộ.')
h('3. Bằng chứng mới đo trên dữ liệu phát triển')
p('Chạy results/research-options-20261115/audit_development.py. Không đọc đặc trưng hoặc nhãn đợt xác nhận mới, không train/tune model. Audit graph dùng duy nhất c0021; missingness dùng selection c0021–c0022, chỉ train:* positives, cùng cohort của thí nghiệm cũ.')
table(['Kiểm tra','Kết quả','Ý nghĩa và giới hạn'],[
('Đa dạng graph','37.569 request, 4 tập cạnh graph, 585 route chuẩn hóa','Topology có rất ít biến thể so với số request; chưa có nhãn BOLA cho phép kết luận graph vô dụng.'),
('Đoán graph từ route/method','Fit bảng đa số trên 70% đầu theo thời gian; trên 30% sau, route đã gặp bao phủ 81,22%; đúng graph 99,20% trong nhóm đó','B nhiều khả năng lặp lại thông tin route; 18,78% request có route chưa gặp nằm ngoài con số accuracy này.'),
('Request có object','291 request có object trong phần test với route đã gặp: đoán đúng graph 100%','Chỉ một khúc và một phân nhóm nhỏ; không suy thành kết luận phổ quát.'),
('B có/không có giá trị','ib_new_object_route_rate thiếu ở 90,48% cửa sổ âm, nhưng chỉ 3,23% cửa sổ dương','Mô hình có thể dùng việc có binding object để nhận ra workflow. Không tự chứng minh thiếu telemetry hay label leakage.'),
('Selection','1.292 cửa sổ, 31 dương, chỉ 6 lượt BOLA độc lập theo báo cáo gốc','Nhiều cửa sổ chồng lấn không thay cho số lượt độc lập.'),
])
for col,r in audit['missingness_only_diagnostic'].items():p(f'Chẩn đoán chỉ dùng cờ có dữ liệu của {col}: PR-AUC={r["pr_auc"]:.4f}. Đây là thăm dò không fit; không phải đối chứng HTTP khớp hoàn toàn về giá trị hoặc thời gian.')
p('Bằng chứng có sẵn: A_base PR-AUC 0,9836; A_base+B_workload_object 1,0, nhưng CI so với đối chứng HTTP route vẫn chạm 0. A_strong và A_strong+HTTP_matched_delay đều đạt 1,0 trên selection. HTTP cùng độ trễ 5 giây cũng cứu được mẫu A_base bỏ sót. Vì vậy chưa thể quy phần cải thiện cho SPIFFE.')
p('Phát hiện cần rà soát: ml/features_v2.py::object_ids loại opaque ID bài đăng công khai và có chú thích viện dẫn thay đổi AUC sau khi loại. Loại tài nguyên công khai có thể có lý do nghiệp vụ, nhưng lựa chọn đã chịu ảnh hưởng kết quả. Phải định nghĩa loại tài nguyên từ semantics trước dữ liệu mới; giữ đối chứng A có đếm mọi object và A tách public/protected. Không coi mọi public object là benign ground truth, cũng không coi mọi object mới là trái quyền. Chưa thay đổi parser đang khóa.')
h('4. Nghiên cứu bên ngoài nói gì?')
p('OWASP API1 giải thích BOLA là kiểm tra quyền trên đối tượng cụ thể, không chỉ quyền gọi endpoint [1]. SPIFFE cung cấp danh tính phần mềm [2]. NIST SP 800-228-upd1 phân biệt service authorization với end-user-to-resource authorization [3]. Suy luận áp dụng cho đồ án: graph và PDP hiện tại có thể xác thực đúng dịch vụ nhưng vẫn thiếu thông tin quyết định user có quyền trên object hay không.')
p('BOLAZ nghiên cứu luồng producer–consumer của resource ID bằng phân tích tĩnh và kiểm tra ủy quyền runtime [4]. Đó là nguồn ý tưởng về quan hệ sinh–dùng object, không phải bằng chứng graph SPIFFE thụ động sẽ thắng HTTP; bản đã đọc là preprint arXiv, không dùng dòng venue placeholder làm xác nhận xuất bản.')
p('Nghiên cứu IJIS 2025 dùng OpenAPI→Colored Petri Nets và conformance checking [5]. Điểm hữu ích là kiểm tính hợp lệ của workflow; hạn chế là cần specification đủ chính xác và links giữa operations. Request/response semantics vốn quan sát từ HTTP phải được cho baseline HTTP tương ứng, không tự đổi tên thành B.')
p('Preprint Cross-Evidence Authorization State Learning, 31/10/2026, đề xuất trạng thái quyền theo subject/resource/object/action, có bằng chứng độc lập, cách ly cập nhật và thời hạn [6]. Tuy nhiên benchmark là simulator tất định, không phải traffic production được gán nhãn độc lập; chỉ dùng làm giả thuyết, không coi các số tốt trong paper là bảo đảm cho crAPI.')
p('Zanzibar là tham khảo cho quan hệ quyền và tính nhất quán khi quyền thay đổi, không phải model anomaly detection [7]. Arp và TESSERACT nhấn mạnh hạn chế sai lệch thiết kế/đánh giá, nhất là quan hệ thời gian [8,9]. W3C Trace Context hỗ trợ tương quan trace; trace ID không phải bằng chứng user được phép đọc object [10].')
h('5. Các hướng khả thi, xếp theo thứ tự ưu tiên')
table(['Hướng','Cách làm cụ thể','Bám đề cương / điều kiện dừng'],[
('A. Kiểm chứng B hiện có','Matched HTTP time/history/route; cờ missingness; đối chứng xáo trộn B trong cùng route, thời gian, vai trò và tình trạng có object. Giữ A mạnh, A cơ sở, B_core và B tương tác.','Bám nhất. Xáo trộn phải giữ coherence theo request/block; mất điểm khi xáo trộn chỉ là bằng chứng chẩn đoán, không chứng minh nhân quả. Nếu graph gần như cố định theo HTTP và không cứu lỗi độc lập, dừng mở rộng graph thuần.'),
('B. Đa dạng workflow BOLA thật','Pilot mechanic report qua đường ingress hiện có; nền đọc nhiều report của chính mình; tấn công đọc report đã xác minh của người khác; giữ burst/slow và cùng tài khoản có cả benign/attack.','Sát phạm vi BOLA/crAPI. Không bảo đảm B có lợi vì cả hai vẫn có thể đi cùng graph. Nếu bị ACL callback chặn, lưu kết quả; không đổi policy giữa đợt hiện tại.'),
('C. Hồ sơ B có điều kiện theo workflow','Độ mới/hiếm của cạnh SPIFFE trong cùng method/route; lịch sử theo user và role; chuyển tiếp có trace/span đáng tin; novelty tương tác object–edge.','Mở rộng cách trích B; dùng làm thí nghiệm mới sau freeze mới. Nếu HTTP suy graph hầu hết và không có biến thiên hữu ích thì không đầu tư GNN/Transformer.'),
('D. Ngữ cảnh quyền object quan sát độc lập','Observer bất đồng bộ từ application authority: grant/action, expiry/revoke, version, binding object→workflow; ALLOW/DENY/UNKNOWN. Có baseline luật quyền trực tiếp.','Cơ chế sát BOLA nhất nhưng bổ sung nguồn thông tin và có thể đổi phạm vi B. Trao đổi GVHD trước khi thay bài toán chính. Nếu luật quyền đã giải hết thì không tuyên bố ML tạo ra đóng góp đó.'),
('E. Học trạng thái quyền từ bằng chứng','Creator/scoped collection/sharing/revocation; chặn self-confirmation từ HTTP 200, giữ UNKNOWN khi bằng chứng không đầy đủ, TTL và chống nhiễm lịch sử.','Mở rộng lớn hơn D, tốn công và có sai số suy quyền. HTTP body/response phải được cho A mở rộng cùng điều kiện; identity xác thực bảo vệ provenance chưa tự tạo thông tin phân biệt.'),
('F. Đổi trọng tâm đóng góp','Nếu B không cải thiện: báo giới hạn quan sát của ZTA-only logs, mô hình HTTP mạnh, khả năng truy vết/evidence và đánh giá hệ thống thật.','Kết quả nghiên cứu có ích nhưng không tự đáp ứng tiêu chí A+B>A hiện tại. Cần GVHD chấp thuận điều chỉnh tiêu chí và tài liệu.'),
])
p('Không ưu tiên đổi sang deep learning, thêm deny/posture/lateral làm positive BOLA, tăng kích thước B hàng loạt, hoặc chọn cửa sổ khác thay cửa sổ 5 phút. Có thể dùng lịch sử 30 phút/2 giờ làm features causal trong cửa sổ 5 phút, nhưng A cần được hưởng lịch sử HTTP tương ứng. Điều chỉnh calibration có thể giúp FPR/recall, không tự làm tăng PR-AUC hay tạo CI dương.')
h('6. Thiết kế thí nghiệm tiếp theo có thể bảo vệ được')
p('Bước 1 — chẩn đoán trước: đặt điều kiện tiên quyết B có biến thiên sau khi cố định route/user-object; kiểm identity coverage và tính tin cậy request ID. BFF hiện nhận x-request-id từ header; chú thích nói do ingress sinh chưa thay cho kiểm chứng ingress ghi đè/kiểm tra header. Không đánh đồng tập cạnh request với cây nhân quả parent–child.')
p('Bước 2 — pilot nhỏ sau đợt hiện tại: tạo và đọc object bằng workflow ứng dụng thật, xác minh quyền từ semantics/source độc lập. HTTP 200 đơn lẻ không đủ xác nhận BOLA; 403/404/unknown không tự thành mẫu âm. Bộ pilot có sẵn chỉ kiểm tính khả thi, chưa có dữ liệu để tuyên bố hiệu quả.')
p('Bước 3 — corpus có đối chứng khó: nền cùng endpoint, cùng vai trò, tương đương số object/request và nhịp độ; gồm first-time authorized access; tấn công ít object và rải chậm. Nếu app không hỗ trợ sharing hợp lệ, không bịa grant: dùng nhiều object tự tạo hoặc mô tả rõ giới hạn. Phân bố kịch bản xác định từ threat model trước khi xem model; tránh chế tạo graph bất thường chỉ cho attack để ưu ái B.')
p('Bước 4 — tách development/calibration/confirmation theo thời gian với buffer; holdout cả workflow/tài khoản/object nếu khả thi; không cho cùng identity/nhịp độ của generator trở thành nhãn. Mọi lựa chọn A/B, baseline, threshold, primary comparison, quy tắc loại khúc và số lượt cố định trước thu mới. Dùng unit bootstrap theo lượt và block nền; thêm sensitivity bootstrap theo chunk/day nếu lượt cùng khúc phụ thuộc. Không coi 100 lượt chung một cấu hình là 100 mẫu độc lập tuyệt đối.')
p('Bước 5 — kế hoạch lực thống kê: chỉ dùng development để mô phỏng power và độ rộng CI theo số lượt/block, tỉ lệ benign và effect size; không chọn mẫu cho tới khi p-value đạt. Với A đạt 1,0, trên đúng tập đó không có chỗ để tăng PR-AUC: tăng số lượt chỉ hữu ích khi môi trường mới bộc lộ lỗi thật của A mà B khắc phục. Báo riêng recall cửa sổ, recall theo lượt và detection delay; tiêu chí chính trong đề cương là cửa sổ 5 phút.')
p('Bước 6 — shadow: hoàn thành 24 giờ theo kế hoạch repo sau khi các campaign dừng; 24 giờ là kế hoạch thực hiện, không phải con số bắt buộc ghi rõ trong PDF. Đo false alerts theo user-hour và trên cửa sổ đã xác minh là benign, coverage, FPR kèm CI block. Base rate production có thể khác lab; PR-AUC và precision phải gắn phân bố được đo. Không lấy tỉ lệ cảnh báo làm FPR khi chưa xác minh nhãn.')
h('7. Các lỗ hổng đánh giá và điều phối vừa phát hiện')
p('1) ml/confirm_b_directions.py xuất ci_minus_A_strong, nhưng chưa xuất CI trực tiếp cho primary A_base+B_workload_object − A_base như protocol yêu cầu. HTTP control cũng chỉ có CI so với A_strong, chưa có ΔB so với cùng HTTP control. So sánh này phải bổ sung từ predictions đã khóa, không sửa model hoặc ngưỡng.')
p('2) ml/confirm_ab.py có baseline và CI cho primary A+B_context của nhánh AB, nhưng không tự cung cấp CI cho primary B_workload_object của nhánh B-directions. Báo đủ baseline n_obj/n_obj_new/n_obj÷n_req/PDP deny với ngưỡng đã khóa; so sánh primary B tương tác với baseline bằng cùng bootstrap.')
p('3) scripts/run_bola_confirmation2.sh hiện chưa gọi HTTP matched-delay evaluation trên dữ liệu confirmation2. Runner timing riêng đọc results/b-directions-confirmation-20261114 và chờ nhánh AB cũ. Cần chạy offline diagnostic riêng cho confirmation2, giữ nguyên recipe/threshold timing đã freeze và ghi rõ scope diagnostic; không tuyên bố đã có đối chứng mới khi nó chưa chạy.')
p('4) Pilot hiện chờ AB_CONFIRMATION_FINISHED của nhánh cũ, không chờ BOLA_CONFIRMATION2_FINISHED. Chưa thể mặc định pilot sẽ tự chạy đúng sau đợt 32h. Cần kiểm lịch phụ thuộc và không cho pilot gửi traffic vào cửa sổ xác nhận.')
p('5) Protocol đặt mục tiêu ≥40 lượt, nhưng evaluator B hiện chỉ kiểm có hai lớp và ≥100 cửa sổ âm; chưa có gate ≥40 lượt hoặc đủ từng biến thể. Bổ sung kiểm đếm/report riêng; nếu không đủ thì báo thiếu theo kế hoạch, không âm thầm kéo dài campaign tới khi đạt significance.')
p('6) Một số comment/tests cũ coi recall theo lượt là tiêu chí chính; PDF ghi mô hình theo cửa sổ 5 phút. Cần dùng số cửa sổ làm nghiệm thu chính, số lượt dùng CI/coverage và metric phụ. CI hiện được làm tròn 4 chữ số; khi gần 0 phải lưu thêm full precision, không tuyên bố đạt từ giá trị −0,0.')
p('Tất cả các mục trên mới là phát hiện và kế hoạch. Không chỉnh frozen source, manifest, model, runner, policy hay tiến trình hiện tại trong lượt nghiên cứu này. Thêm evaluator/report đọc artifact là cách sửa ít ảnh hưởng; phải ghi dấu thời điểm và không đổi phép so sánh chính đã đăng ký.')
h('8. Kế hoạch thực hiện và tiêu chí quyết định')
table(['Mốc','Việc','Sản phẩm / quyết định'],[
('Trong đợt 32h','Giữ nguyên thu; hoàn tất kế hoạch audit/evaluator offline, chưa xem kết quả model mới để chọn hướng.','Audit hiện tại đã lưu, kèm script và SHA256 input.'),
('Sau khi thu/xuất xong','Đánh giá tất cả recipe đã khóa; bổ sung CI primary và baseline; matched-delay diagnostic; kiểm chất lượng, số lượt/biến thể.','Một bảng kết quả có trạng thái đạt/chưa đạt từng tiêu chí. Nếu B có lợi nhưng chỉ do route/missingness, chưa chốt đóng góp ZTA.'),
('Tiếp theo, khoảng 1–2 ngày làm việc nếu môi trường thuận lợi','Pilot mechanic report, đo matched benign/attack và biến thiên graph, kiểm authority quyền.','Chỉ tiếp tục thu lớn nếu pilot cho thấy vấn đề khả thi và nguồn bằng chứng đủ. Đây là ước lượng công việc, không phải cam kết runtime.'),
('Trước một campaign mới','Trao đổi GVHD nếu cần thêm entitlement/response semantics hoặc sửa mục tiêu; đăng ký protocol mới và thiết kế power trên development.','Quyết định A/B/C hay mở rộng D/E, không tiếp tục thử vô hạn cùng graph tĩnh.'),
('Sau các campaign','Shadow và kiểm khoảng trống mTLS/PDP/posture, hoàn thiện báo cáo.','Đóng các đầu ra vận hành riêng, không để tập trung model làm sót nghiệm thu hệ thống.'),
])
p('Khuyến nghị cá nhân: ưu tiên A+B ở trên theo nghĩa kiểm chứng công bằng và đa dạng workflow; không đặt cược duy nhất vào 5 cột ib_*. Nếu pilot cho thấy quyền object là thông tin duy nhất phân biệt được hành vi, chọn D với GVHD; nếu không có nguồn quyền thì F là phương án trung thực. Không có tỷ lệ xác suất thành công đáng tin cậy để gán cho các hướng lúc này.')
h('9. Tài liệu gốc và bằng chứng tái lập')
refs=[
('1. OWASP API1:2023 — BOLA','https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/'),
('2. SPIFFE Overview','https://spiffe.io/docs/latest/spiffe-about/overview/'),
('3. NIST SP 800-228-upd1 — API Protection','https://doi.org/10.6028/NIST.SP.800-228-upd1'),
('4. BOLAZ — arXiv preprint, v2 15/07/2025','https://arxiv.org/abs/2507.02309'),
('5. Santos Filho et al., IJIS 2025 — OpenAPI/CPN','https://doi.org/10.1007/s10207-024-00970-5'),
('6. Cross-Evidence Authorization State Learning — preprint 31/10/2026, synthetic benchmark','https://arxiv.org/abs/2611.00738'),
('7. Zanzibar, USENIX ATC 2019','https://www.usenix.org/conference/atc19/presentation/pang'),
('8. Arp et al., USENIX Security 2022','https://www.usenix.org/conference/usenixsecurity22/presentation/arp'),
('9. TESSERACT, USENIX Security 2019','https://www.usenix.org/conference/usenixsecurity19/presentation/pendlebury'),
('10. W3C Trace Context','https://www.w3.org/TR/trace-context/'),
('11. OWASP crAPI challenge solutions — vehicle và mechanic report','https://github.com/OWASP/crAPI/blob/develop/docs/challengeSolutions.md')]
for title,url in refs:p(title+' — '+url)
p('Bằng chứng cục bộ: results/research-options-20261115/observability-audit.json, audit_development.py, audit-run.log; results/b-directions-20261114/evaluation/comparison.json; http-controls/controls.json; timing-control/result.json; docs/B-OBJECT-BINDING-PROTOCOL-2026-11-14.json. Code locations trong mục 7 là trạng thái đọc ngày 15/11; không suy rằng các thay đổi đề xuất đã được thực hiện.')
path=root/'NGHIEN-CUU-HUONG-DAP-UNG-DE-CUONG-2026-11-15.docx';doc.save(path)
check=Document(path)
assert len(check.tables)==4 and len(check.paragraphs)>50
print(path, 'verified',len(check.paragraphs),'paragraphs',len(check.tables),'tables')
