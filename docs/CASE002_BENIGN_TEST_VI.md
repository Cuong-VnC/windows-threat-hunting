# Case 2: kiểm thử task quản trị hợp lệ

Bài thử đã hoàn tất ngày 2026-12-13: một task inventory hợp lệ tạo ra một Event 4698
và không khớp rule. Task đã được xóa, audit Success được trả về trạng thái ban đầu.
Log và danh sách tiến trình được giữ local trong `data/raw/`.

## Cấu hình bài thử

Task chạy theo yêu cầu dưới tài khoản hiện tại, dùng quyền Limited, không ẩn và
không có trigger định kỳ. Mục đích là xuất danh sách tiến trình của máy ra CSV.
Kết quả được kiểm tra bằng LastTaskResult=0, file đầu ra và Event 4698 đúng TaskName.
Nhãn hợp lệ dựa trên mục đích và kết quả đã ghi nhận, không chỉ dựa vào tên task.

## Thu mẫu trên máy khác

Mở PowerShell có quyền quản trị tại thư mục repo:

```powershell
.\scripts\collect_benign_task.ps1
```

Script sao lưu audit policy, bật Success cho Other Object Access Events nếu cần,
tạo/chạy task inventory rồi xuất riêng Event 4698 của task. Khối cleanup xóa task và
khôi phục audit Success. Capture được lưu trong `data/raw/benign-task-<UTC>/`.
Đọc `capture.json` và các file audit trước/sau để kiểm tra kết quả, kể cả khi script báo lỗi.

Có thể xem trạng thái audit trước khi chạy:

```powershell
auditpol /get /subcategory:"Other Object Access Events"
```

Thiếu audit Success có thể khiến 4698 không được ghi; thiếu event không chứng minh
rằng task chưa được tạo. Subject là tài khoản tạo task, còn Principal trong
TaskContent là tài khoản chạy được cấu hình.

## Phân tích mẫu đã thu

Thay đường dẫn bằng thư mục capture thực tế:

```powershell
.\.venv\Scripts\python.exe -m wth run '.\data\raw\benign-task-<UTC>\admin-visible.evtx'
```

Kỳ vọng một event và không có alert. Nếu không có event, lỗi đọc hoặc có alert,
kiểm tra capture và cấu hình trước khi sửa rule. Lỗi đọc không phải kết quả âm tính.

Đây là một đối chứng hợp lệ có cấu hình cụ thể. Nó chưa đo được false-positive rate
trên nhiều máy hoặc các công cụ inventory được phép dùng SYSTEM/task ẩn.

## Tham khảo

- [Audit Other Object Access Events](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-other-object-access-events)
- [Event 4698](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698)
- [tasklist](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/tasklist)
