# Callback consistency — v4.4

Audit trước đây chỉ resolve observation sớm nhất của mỗi callback request ID. Observation sau dù khác entity/payload hoặc thuộc parent khác vẫn có thể bị bỏ qua. Đã tái hiện cả hai trường hợp PASS sai, rồi sửa để toàn bộ observations được audit phải resolve về cùng một parent; bất kỳ observation không ghép được hoặc mâu thuẫn đều làm gate fail và ID đó không được ghi vào parent_of.

Đồng thời từ chối clock tolerance âm/NaN/infinity/bool; không dùng parent interval đảo chiều, timestamp bool hoặc không hữu hạn để xác lập correlation. Các log Envoy/OPA nhất quán của cùng callback vẫn được gộp bình thường.

47 test collector/evidence/security/callback qua, gồm các hồi quy mới thất bại trước khi sửa. Manifest v4.4 và shell syntax runner đã kiểm thành công. Dùng `bash scripts/run_thesis_collection_v4_4.sh` cho lần thu mới. Giữ manifest và runner lịch sử; không tái chứng nhận dataset cũ. Chưa chạy traffic/campaign mới, chưa kết luận đóng mọi hạng mục audit hoặc đạt mục tiêu model.
