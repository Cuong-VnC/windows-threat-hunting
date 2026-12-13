# Chuẩn bị và đưa Project 1 lên GitHub

Bản local: `windows-threat-hunting`, phiên bản ứng dụng 0.2.0, nhánh `main`.
Mô tả đề xuất:

> Offline Windows EVTX investigation with scoped Sigma detections, evidence-linked UTC timelines, SQLite and a Streamlit dashboard.

Topics đề xuất: `soc`, `threat-hunting`, `windows-event-log`, `sigma-rules`,
`chainsaw`, `digital-forensics`, `streamlit`, `python`, `cybersecurity-portfolio`.

## Nội dung đã chuẩn bị

- LICENSE GPL-3.0-only cho đóng góp riêng; NOTICE mô tả nguồn và thay đổi.
- Mapping Chainsaw giữ GPL; trích đoạn Sigma/dataset có nguồn và giấy phép tương ứng.
- README, báo cáo, 36 ảnh minh chứng và video walkthrough 180 giây.
- Dữ liệu demo synthetic; không kèm EVTX gốc, log máy cá nhân hoặc inventory.
- CI Windows kiểm tra Ruff, demo và pytest; quyền Actions chỉ đọc nội dung repo.
- `.gitignore` loại môi trường, công cụ tải về, cache, log thô và kết quả local.
- `scripts/check_release.py` kiểm tra đúng tập file Git có thể đưa lên, chỉ báo
  đường dẫn/dòng có vấn đề, không in giá trị nghi là bí mật. Đây là kiểm tra có
  phạm vi, không bảo đảm phát hiện mọi dạng bí mật. Ảnh/video đã được xem riêng.

Kiểm tra lại trước khi đẩy:

```powershell
.\.venv\Scripts\python.exe scripts/check_release.py --output reports/runs/github-preflight.json
.\.venv\Scripts\python.exe -m ruff check src app scripts tests
.\.venv\Scripts\python.exe -m pytest -q
git status --short
git log -1 --format=fuller
```

Không dùng `git add -f` để vượt qua ignore. Commit phát hành local dùng địa chỉ
GitHub noreply thay email cá nhân. Tên hiển thị được giữ từ cấu hình Git sẵn có;
kiểm tra địa chỉ noreply trong GitHub Settings → Emails nếu cần gắn đúng tài khoản.
Không lưu token hay mật khẩu vào remote URL, file hoặc lệnh trong lịch sử shell.

## Bước công khai sau khi chủ repo xem bản local

1. Đăng nhập tài khoản GitHub của anh và tạo repo trống `windows-threat-hunting`.
   Chọn Public nếu anh muốn dùng làm portfolio. Không khởi tạo thêm README,
   `.gitignore` hoặc LICENSE vì bộ local đã có đủ.
2. Dùng URL HTTPS chính xác của repo vừa tạo. Lệnh dưới đây yêu cầu nhập URL;
   không chứa username/token đoán sẵn:

```powershell
$projectRemote = Read-Host 'Paste the HTTPS URL of your empty GitHub repository'
if ($projectRemote -notmatch '^https://github\.com/[A-Za-z0-9_.-]+/windows-threat-hunting(?:\.git)?$') {
    throw 'Check the exact GitHub repository URL before continuing.'
}
git remote add origin $projectRemote
git push -u origin main
```

Nếu đã có origin, dùng `git remote -v` kiểm tra trước; không tự ghi đè remote.
3. Mở Actions → Verify lab, chờ kết quả xanh. Mẫu benign thực tế là dữ liệu riêng
   không đưa lên repo, nên một test tương ứng sẽ skip trên runner; không mô tả
   đó là 48/48 test có dữ liệu đầy đủ trên GitHub.
4. Kiểm tra README, sơ đồ, ảnh/video, links và giấy phép GitHub nhận diện. Điền About
   và topics phía trên. Chỉ thêm badge CI sau khi có repo thật và lần chạy thực tế.
5. Có thể tạo release `v0.2.0` sau khi CI thành công, dùng nội dung
   [RELEASE_NOTES.md](RELEASE_NOTES.md). Không đính kèm raw evidence hoặc công cụ tải về.

Chưa tạo repo, chưa thêm remote và chưa push trong giai đoạn chuẩn bị này.
Không khẳng định CI GitHub đã chạy khi mới có YAML local.
