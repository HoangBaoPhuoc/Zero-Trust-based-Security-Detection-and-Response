# patches-cuoi
- `0001`–`0017`: `git format-patch 0fc31629..911dc468`, nhánh `fix/zt-enforcement`. `0001` chỉ ghi lại các sửa cục bộ vốn đã chạy trước đợt này. `0011`, `0012`, `0014`, `0015` chỉ sửa script kiểm tra. `0016` chỉ sửa tài liệu.
- `bff-dang-chay-so-voi-6d5ee588.diff`: ảnh BFF đang chạy KHÔNG build từ nhánh này. Nó là bản đang chạy trước đó (commit `6d5ee588`) cộng phần BFF của bản vá 0003, để chỉ đưa vào một thay đổi.
- Mã băm `main.py` đọc trong pod: BFF `362c17e7efe8a80723b2359b5e0efefaed276b641fb652aad71d0b9fdd14ea18`, incident-analyzer `74d25dda4011136dbda6a7a84b5231d12a4d6e576c39f2efaf0985903daf83c3` (trùng `services/incident-analyzer/main.py` của nhánh).
