# Đưa Project 1 lên GitHub

Repo: `windows-threat-hunting`, nhánh `main`, phiên bản ứng dụng `0.2.0`.
Repo đã được push ngày 2026-12-15: https://github.com/Cuong-VnC/windows-threat-hunting.
Workflow Verify lab đã chạy thành công. Các bước dưới đây dùng để tham khảo khi
tạo bản sao repo hoặc phát hành phiên bản tiếp theo.

Mô tả đề xuất cho mục About:

> Offline Windows EVTX investigation with Sigma rules, UTC timelines, SQLite and Streamlit.

Topics: `soc`, `threat-hunting`, `windows-event-log`, `sigma-rules`, `chainsaw`,
`digital-forensics`, `streamlit`, `python`, `cybersecurity-portfolio`.

## Kiểm tra trước khi push

```powershell
.\.venv\Scripts\python.exe scripts/check_release.py --output reports/runs/github-preflight.json
.\.venv\Scripts\python.exe -m ruff check src app scripts tests
.\.venv\Scripts\python.exe -m pytest -q
git status --short
git log -1 --format=fuller
```

`check_release.py` kiểm tra đường dẫn, loại file, một số mẫu token và thông tin local
trong tập file Git. Kết quả chỉ báo đường dẫn/dòng; ảnh và video cần xem riêng.
Đây không phải công cụ phát hiện mọi dạng bí mật.

Code riêng dùng GPL-3.0-only; NOTICE ghi nguồn, thay đổi và giấy phép bên thứ ba.
Log thô, công cụ tải về, `.venv`, cache và kết quả chạy được Git-ignore.
Commit dùng email noreply; đối chiếu với GitHub Settings → Emails nếu cần gắn
commit với tài khoản. Giữ token/mật khẩu ngoài file, remote URL và lịch sử lệnh.

## Tạo repo và push

1. Tạo repo trống `windows-threat-hunting` trên tài khoản GitHub muốn dùng.
   Chọn Public để làm portfolio. Bỏ qua tùy chọn tạo README, LICENSE và `.gitignore`
   vì các file này đã có trong bản local.
2. Dán URL HTTPS của repo vừa tạo:

```powershell
$projectRemote = Read-Host 'Paste the HTTPS URL of your empty GitHub repository'
if ($projectRemote -notmatch '^https://github\.com/[A-Za-z0-9_.-]+/windows-threat-hunting(?:\.git)?$') {
    throw 'Check the exact GitHub repository URL before continuing.'
}
git remote add origin $projectRemote
git push -u origin main
```

Nếu đã có `origin`, kiểm tra bằng `git remote -v` trước khi thay đổi.

3. Mở Actions → Verify lab và kiểm tra kết quả. Capture benign là dữ liệu riêng,
   nên test tương ứng sẽ skip trên runner. Kết quả 48/48 là của máy local có capture.
4. Kiểm tra README, ảnh, video, liên kết và giấy phép. Điền About/topics; thêm badge
   CI sau khi workflow chạy thành công trên repo thật.
5. Có thể tạo release `v0.2.0` với [release notes](RELEASE_NOTES.md).
   Chỉ đính kèm source đã kiểm tra; giữ raw evidence và binary tải về ở ngoài.
