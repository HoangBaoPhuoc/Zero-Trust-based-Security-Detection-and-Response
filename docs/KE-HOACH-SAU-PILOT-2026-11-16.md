# Sau pilot pair-session — 16/11/2026

## Quyết định từ dữ liệu đã kiểm

Pilot đã đạt end-to-end nhưng chưa đủ điều kiện campaign chính. Giữ nguyên
raw data, source freeze, policy, model và tập xác nhận cũ. Không gia hạn thu
cùng workflow chỉ để tìm B tốt hơn. Gate phân bố B là chẩn đoán quan sát;
không dùng trạng thái 0/12 để kết luận A+B không thể vượt A.

## Thứ tự công việc tiếp theo

1. **Chốt cơ chế có thể quan sát trước request.** Rà workflow mechanic report
   sẵn có và nguồn quyền user–object–action từ endpoint chủ sở hữu, authenticated
   creation hoặc application authorization service. Phân biệt thời điểm nghiệp
   vụ xảy ra, thời điểm log phát sinh và thời điểm collector thực sự nhận được.
   Không lấy fixture/owner map của generator, nhãn, response đang dự đoán hoặc
   dữ liệu tương lai làm feature. Thiếu bằng chứng quyền thì UNKNOWN; ownership
   riêng lẻ không chứng minh DENY ở hệ có delegation/sharing.
2. **Khóa một pilot development riêng trước traffic.** Đối chứng cùng actor,
   method/route, object familiarity, request budget và tốc độ. Hai arm dùng cùng
   cách lấy session; không đổi policy giữa benign/attack để tạo tín hiệu B.
   Workflow mới là mở rộng kiểm chứng, không tự thay primary B_CORE đã định.
   Kiểm coverage, response semantics và nguồn quyền trước khi kéo dài thời gian.
3. **Đánh giá đóng góp có điều kiện trên development phù hợp.** Giữ A_base và
   A_strong (HTTP route/user–object/history), so từng bản với B_CORE trên cùng
   cohort/split/deadline. Cho phép model học tương tác, báo missingness/HTTP
   controls và baseline luật nếu có quyền đầy đủ. Không ghi công ML khi luật
   quyền đã giải bài toán. Pilot hiện tại không đủ history/population để báo
   hiệu quả vận hành hoặc FPR <=1%.
4. **Hoàn thiện collector chính và protocol trước campaign.** Nền hỗn hợp cùng
   actor/workflow, benign khó, history >=2h; tách attack-origin và exploit-outcome;
   giữ failed/blocked/unverified có lý do. Khóa split thời gian theo pair/block,
   buffer, calibration, holdout variants, feature/model/ngưỡng và tiêu chí dừng.
   Định nghĩa >=150 giờ nền qua QA và >=100 lượt độc lập; không cộng washout,
   số dòng log hay số cửa sổ chồng lấn thành giờ nền/lượt độc lập.
5. **Rà giả thuyết bằng bằng chứng.** Nếu development không hỗ trợ tín hiệu B
   bổ sung, chuẩn bị báo cáo giới hạn và phương án điều chỉnh cho GVHD. Việc
   đổi tiêu chí nghiệm thu/nguồn quan sát phải được thống nhất trước xác nhận.

## Điều kiện để mở campaign chính

Chỉ chuyển sang thu chính khi có protocol cụ thể gắn với workflow, collector
nền đã qua pilot live, deadline A/B thống nhất, cách tính giờ/lượt độc lập và
split/holdout đã khóa. Chất lượng dữ liệu pilot đạt không tự đáp ứng các điều
kiện còn lại. Kết quả âm hoặc chưa rõ về B vẫn phải báo đầy đủ.

Nguồn nội bộ: `TIEN-DO-VA-BUOC-TIEP-THEO-2026-11-16.md`,
`THU-DU-LIEU-READINESS-2026-11-15.md`,
`NGHIEN-CUU-SAU-BOLA-VA-B-2026-11-15.md` và các artifact pilot đã dẫn.
Đây là kế hoạch kỹ thuật dựa trên audit cục bộ, không phải kết quả nghiên cứu mới.

## Research bổ sung ngày 16/11

Audit cohort 159 cửa sổ thuộc các episode đã xác nhận toàn bộ 7 cột B_CORE là
hằng số, mạnh hơn kết quả phân bố 0/12 cặp. Xem
[đề xuất có nguồn và thiết kế thí nghiệm cụ thể](DE-XUAT-NGHIEN-CUU-B-2026-11-16.md).
Ưu tiên kiểm nguồn quyền có thẩm quyền ở chế độ shadow và giữ B_CORE làm phép
so chuẩn; nhánh context mở rộng không được mô tả như B gốc. Mechanic report
còn vướng quyền role trên triển khai này, phải kiểm khả thi trước khi dùng.
