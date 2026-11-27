# Sửa callback tạo mechanic report — 16/11/2026

## Thay đổi đã triển khai

Luồng `POST /workshop/api/merchant/contact_mechanic` hợp lệ gọi nội bộ
`GET /workshop/api/mechanic/receive_report?<query>` nhưng ACL thiếu cạnh
workshop→workshop, khiến callback bị OPA deny và người dùng nhận 403.

Đã bổ sung duy nhất cạnh `aws/crapi-workshop → aws/crapi-workshop`, GET với
prefix `/workshop/api/mechanic/receive_report?` trong source graph. Dấu `?`
giữ ranh giới route dưới matcher startswith hiện tại; endpoint này cần query
parameters. Không cho qua `receive_report_extra`.

Đã sinh lại `opa/crapi-policies/service_acl.rego` và NetworkPolicy AWS. Network
policy thêm ingress từ chính workshop tới workshop ở cổng 8000/15006. Chỉ
NetworkPolicy `aws-pod-crapi-workshop` được apply; ACL ConfigMap được patch
đúng key `service_acl.rego` ở cả hai cluster để giữ source/runtime đồng nhất.
OPA dùng watch để nạp lại; không thay image hoặc rollout ứng dụng.

## Kiểm chứng

- Đọc ACL trong bộ nhớ của cả 6 replica OPA qua API đánh giá: khớp source.
  6 ca/replica, tổng 36 ca đều đạt. Đây là kiểm evaluator, tách khỏi traffic app.
- Qua mesh thật: sai nguồn community, sai phương thức POST, self-call sang
  report route khác và route suffix giả đều trả 403 (4/4).
- Qua gateway mTLS/BFF, hai actor lab victim01/victim02 tạo được hai report.
  8 lượt đọc own/foreign trên vehicle location và mechanic report đều trả 200,
  nội dung khớp object và outcome dự kiến của lab. Hash/body/object ID và
  VIN/location được replay độc lập (8/8).
- Hai callback thật đều OPA allow. 8 measurement request có HTTP+OPA exact
  request-ID coverage 100%. Không nối callback với root bằng gần timestamp.
- Runtime trước/sau sửa chỉ khác hash `service_acl.rego` trong phần policy;
  image/deployment không đổi. Runtime sau triển khai và sau probe khớp nhau.
- Chạy lại generator cho output giống hệt; kiểm diff whitespace đạt.

Artifact: `results/callback-fix-20261116/` gồm `live-policy-verification.json`,
`mesh-denials.json`, `runtime-change-audit.json`, `runtime-{before,post-deploy,after}.json`,
`workflow-probe/{result,response-replay,trace-audit}.json` và raw export audit.
Bản cấu hình trước sửa được lưu trong thư mục `before/`. Cookie login tạm đã
được dọn sau probe; không đưa credential vào báo cáo.

## Phiên bản dữ liệu và việc còn lại

Manifest mới: `docs/WORKSHOP-CALLBACK-POLICY-2026-11-16.sha256`.
Đây là freeze cấu hình/verification của bản sửa, không phải protocol campaign
ML mới. Các manifest collection cũ giữ nguyên; chúng phản ánh policy cũ và sẽ
không khớp source policy hiện tại. Không ghi đè checksum cũ để chạy tiếp dữ liệu
như cùng một version. Cần khóa protocol collection mới trước pilot/campaign mới.

Probe có 2 actor, 2 report và 8 request, không warmup/matched-window hoặc split
cho model; không dùng để báo gain A+B, FPR vận hành hay số lượt độc lập của
campaign chính. Các foreign reads vẫn thành công theo challenge crAPI: bản
sửa này phục hồi callback hợp lệ, chưa thêm kiểm quyền-object.

Report response replay ở lượt này là kiểm chứng probe riêng. Bộ replay
collector verified mặc định vẫn chỉ hỗ trợ vehicle; việc hoàn thiện report
schema/labeling và correlation parent–child chưa được triển khai trong bản
sửa ACL. Không khởi động campaign dài tự động.
