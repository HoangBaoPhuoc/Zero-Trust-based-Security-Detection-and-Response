"""KHOI3.md from the evidence files of block 3 only."""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from evallib import *
import statistics as st
J = lambda p: json.load(open(EV/p)); n1 = lambda v, d=1: '–' if v is None else f'{v:,.{d}f}'.replace(',', '_').replace('.', ',').replace('_', '.')
e1, e2, e3, e4, k1, k3, f4, y, rt = J('E1/summary.json'), J('E2/summary.json'), J('E3/summary.json'), J('E4/summary.json'), J('K1/summary.json'), J('K3/summary.json'), J('F4/k8s-doichieu.json'), J('K1/sau-yc9.json'), J('E1-rate.json'); O = []; w = O.append
w('# Khối 3: độ trễ và chịu tải\n\nĐo từ 07:25 tới 12:07 UTC ngày 24/12/2026, sau khi đã sửa hạ tầng, không có lưu lượng nền. Mọi số lấy từ `evidence/`, tạo bằng `scripts/report_khoi3.py`.\n')
w('## Các ý chính\n'); d = e1['them']; T = k1['yc9']['chenh']
w(f"1. **Chi phí của Zero Trust trên một chặng gọi:** mTLS thêm {n1(d['p50']['mtls_ms'], 2)} ms, OPA thêm {n1(d['p50']['opa_ms'], 2)} ms (p50). Ở p99 là {n1(d['p99']['mtls_ms'], 2)} ms và {n1(d['p99']['opa_ms'], 2)} ms.")
w(f"2. **Sức chịu tải:** cả 3 lần đều giữ được {rt['giu_duoc']} yêu cầu/giây. Từ {rt['bao_hoa']} yêu cầu/giây thì p99 vượt 5 giây. Chỗ nghẽn là BFF: chỉ có 1 bản sao và bị giới hạn 0,3 nhân CPU. Gateway và OPA còn dư.")
w(f"3. **Sang cloud khác** thêm khoảng {n1(e4['lien_cloud']['net_p50']-e4['cung_cum']['net_p50'], 0)} ms mỗi lời gọi, lớn hơn nhiều so với chi phí của mTLS và OPA. RTT của đường WireGuard là khoảng 188 ms.")
w(f"4. **YC9 (lớp phát hiện không ảnh hưởng người dùng) không đạt hoàn toàn:** bật lớp phát hiện làm p50 tăng {n1(min(T['p50']))}–{n1(max(T['p50']))} ms và p95 tăng {n1(min(T['p95']), 0)}–{n1(max(T['p95']), 0)} ms, ở cả 3 cặp đo.")
w("5. **Mất nhật ký khi Promtail ngừng lúc tải cao:** xem mục K1.\n6. **incident-analyzer** xử lý đủ 500/500 cảnh báo, không mất cảnh báo nào.\n")
w(f"## E1. Chi phí của mTLS và OPA (`kb2-dotre`)\n\n{e1['0-khong-sidecar']['rate']} yêu cầu/giây, 5 lần mỗi cấu hình, thứ tự xáo trộn, không rơi yêu cầu nào. Giá trị là trung vị của 5 lần.\n\n| Cấu hình | n | p50 (ms) | p95 (ms) | p99 (ms) |\n|---|---|---|---|---|")
for k, l in (('0-khong-sidecar','Không sidecar'), ('1-mtls','Sidecar + mTLS STRICT'), ('2-mtls-opa','Sidecar + mTLS + OPA')): w(f"| {l} | {n1(e1[k]['n'], 0)} | {n1(e1[k]['p50'], 2)} | {n1(e1[k]['p95'], 2)} | {n1(e1[k]['p99'], 2)} |")
w("\n## E2. Chịu tải (`kb2-chiutai`)\n\n| Yêu cầu/giây | Số lần đo đủ | p50 (ms) | p95 (ms) | p99 (ms) | Hoàn thành/giây | CPU cao nhất của BFF |\n|---|---|---|---|---|---|---|")
for x in e2: w(f"| {x['rate']} | {x['runs']-x['stopped']}/{x['runs']} | {n1(x['p50'])} | {n1(x['p95'])} | {n1(x['p99'])} | {n1(st.median(r['ok_s'] for r in x['tu_nhat_ky']))} | {n1(x['cpu_max_bff'], 3)} |")
w("\nTừ 90 trở lên, mỗi lần đo tự dừng sau khoảng 37 giây vì chạm điều kiện dừng, nên không có p50, p95, p99. Số hoàn thành mỗi giây lấy từ nhật ký của WAF. Ba mức 60, 75, 90 là đo thêm để tìm điểm gãy.\n\nKhi quá tải, bước kiểm tra quyền không trả lời kịp thì yêu cầu bị từ chối (403), không được cho qua (`evidence/E2/qua-tai-403.txt`).")
w("\n## E3. OPA (`kb2-opa`)\n\n| Yêu cầu/giây | Quyết định/giây | p50 (ms) | p95 (ms) | p99 (ms) | CPU (nhân) | n |\n|---|---|---|---|---|---|---|")
for x in e3: w(f"| {x['rate']} | {n1(x['dec_per_s'])} | {n1(x['handler_p50'], 2)} | {n1(x['handler_p95'], 2)} | {n1(x['handler_p99'], 2)} | {n1(x['cpu'], 3)} | {n1(x['n'], 0)} |")
w("\nChỉ có cụm AWS, vì đường được thử không gọi sang OpenStack. Mỗi yêu cầu của người dùng sinh khoảng 3 quyết định.")
w("\n## E4. Gọi giữa hai cloud (`kb2-dotre-liencloud`)\n\n| Loại | n | Phần đi đường p50 (ms) | p95 (ms) | p99 (ms) |\n|---|---|---|---|---|")
for k, l in (('cung_cum','Cùng cụm, tới crapi-web'), ('cung_cum_community','Cùng cụm, tới crapi-community'), ('lien_cloud','AWS sang OpenStack, tới crapi-identity')): x = e4[k]; w(f"| {l} | {n1(x['n'], 0)} | {n1(x['net_p50'], 0)} | {n1(x['net_p95'], 0)} | {n1(x['net_p99'], 0)} |")
w("\nNhật ký Envoy ghi thời gian theo mili giây nguyên, nên số cùng cụm chỉ chính xác tới 1 ms.")
w("\n## K1. Thu thập nhật ký và YC9 (`kb4-chiutai-nhatky`)\n\n| Yêu cầu/giây | Dòng/giây | MB/giây | CPU Loki | CPU Promtail (AWS) |\n|---|---|---|---|---|")
for t in k1['tai']: w(f"| {t['rate']} | {n1(t['lines_s'], 0)} | {n1(t['bytes_s']/1e6, 2)} | {n1(t['loki_cpu'], 3)} | {n1(t['promtail_cpu'], 3)} |")
w("\nLoki không loại dòng nào.\n\n**YC9**, 50 yêu cầu/giây, 120 giây mỗi lần:\n\n| Cặp | p50 bật / tắt | p95 bật / tắt | p99 bật / tắt |\n|---|---|---|---|"); a, b = k1['yc9']['on'], k1['yc9']['off']
for i in range(3): w(f"| {i+1} | " + ' | '.join(f"{n1(a[p][i])} / {n1(b[p][i])}" for p in ('p50','p95','p99')) + ' |')
w(f"\n**Mất nhật ký khi tắt Promtail.** {y['ghi_chu']}\n\nNguyên nhân: {y['nguyen_nhan']}\n\n{y['anh_huong']}\n\nCách sửa: {y['cach_sua']}")
w("\n## K3. incident-analyzer (`kb4-chiutai-canhbao`)\n\n| Đồng thời | Gói bằng chứng | Thư | Mất | Trung vị (giây) | p95 (giây) | Cảnh báo/giây | CPU cao nhất | Bộ nhớ (MiB) |\n|---|---|---|---|---|---|---|---|---|")
for x in k3: w(f"| {x['dong_thoi']} | {x['goi_bang_chung']} | {x['thu']} | {x['mat']} | {n1(x['p50'], 2)} | {n1(x['p95'], 2)} | {n1(x['canh_bao_moi_giay'], 2)} | {n1(x['cpu_cao_nhat'], 3)} | {n1(x['bo_nho_mib'], 0)} |")
tot = lambda g: sum(q['so'] for q in f4['dem'] if q['loai'] == g)
w(f"\n## F4. Đối chiếu trạng thái hai cụm (`kb4-k8s-doichieu`)\n\nSo với ảnh chụp ban đầu ({f4['truoc']}): {tot('tự nhiên')} thay đổi tự nhiên của Kubernetes, {tot('bước ở mục 4')} đối tượng do các bước sửa hệ thống, {f4['chua_ro']} chưa rõ nguyên nhân, {f4['do_incident_analyzer']} do incident-analyzer.\n")
w("## Đã dọn\n\nNamespace `eval-bench` trên hai cụm, NodePort `eval-edge`, bản ghi SPIRE tạm và thư mục `~/eval-gen` trên aws_security đều đã xóa.\n\n## Chưa có trong gói này\n\nK2 (tốc độ chấm điểm), L3 (tài nguyên trong 24 giờ) và G3 (cảnh báo giả trong 24 giờ) thuộc khối 4, đang chạy.")
(E/'KHOI3.md').write_text('\n'.join(O)+'\n'); print('\n'.join(O))
