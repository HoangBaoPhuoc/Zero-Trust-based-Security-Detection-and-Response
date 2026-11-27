# Bản vá replay v4.3

Replay ownership inventory trước đây chưa yêu cầu method GET và curl_exit=0; replay creation chưa yêu cầu POST và curl_exit=0. Bản vá chỉ nhận bằng chứng thành công với đúng method. HTTP 200 kèm lỗi transport không đủ chứng minh inventory/creation hoàn tất.

Parser query mặc định bỏ tham số rỗng nên `report_id=7&report_id=` được coi như một ID. Replay hiện giữ tham số rỗng để loại query lặp/rỗng hoặc thừa, đồng thời từ chối absolute URL và fragment ở đường dẫn report.

Đã chứng minh 5 trường hợp sai vẫn qua replay trước bản vá (4 tổ hợp setup/method/transport, 1 duplicate query). Sau vá, chúng bị loại; 44 test collector/evidence/security/callback qua. Manifest mới kiểm thành công và runner qua bash syntax check.

Chạy bản mới bằng `bash scripts/run_thesis_collection_v4_3.sh`. Manifest và runner v4.2 giữ nguyên làm dấu vết lịch sử; không dùng runner cũ với source mới. Chưa chạy campaign hoặc thay đổi lab/dataset/model trong lượt này. Các lỗi trong bộ xác minh không tự chứng minh dữ liệu cũ thực sự gặp các trường hợp đó.
