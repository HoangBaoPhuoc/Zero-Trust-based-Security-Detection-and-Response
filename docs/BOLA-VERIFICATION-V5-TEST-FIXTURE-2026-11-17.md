# Bổ sung manifest V5: sửa fixture test — 17/11/2026

`docs/BOLA-VERIFICATION-V5-2026-11-17.sha256` được giữ nguyên, không sửa. Dòng 105 của nó ghi hash cũ
`a7166149751fe925d795d9ebc1ff10d934d4e31e039513d4259ea7f4f053e488` cho `tests/test_b_research_v3.py`.

Sau khi `warm_community()` được thêm vào luồng thu (sửa lỗi 401 của crapi-community), `FakeClient.request` trong test
`test_v3_full_execution_preserves_freshness_and_balanced_arms` không trả về `posts` cho request community nên test lỗi
(`IndexError` ở nhánh `/vehicle/`). Đã thêm đúng một nhánh vào fixture:

```
elif '/community/' in path:body={'posts':[dict(id='post-1')]}
```

Chỉ sửa test; không đổi mã sản xuất, policy, collector hay mô hình. Hash hiện hành của file nằm trong
`BOLA-VERIFICATION-V5-TEST-FIXTURE-2026-11-17.sha256` (kiểm bằng `sha256sum -c`). Với `tests/test_b_research_v3.py`, hash này thay cho dòng 105
của manifest V5; mọi dòng khác của manifest V5 không đổi.

Kết quả sau sửa: `python -m unittest discover -s tests -p "test_*.py"` — 217 test, OK (trước đó 1 lỗi fixture).
