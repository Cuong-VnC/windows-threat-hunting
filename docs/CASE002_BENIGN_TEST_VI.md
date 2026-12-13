# CASE-002: mẫu task quản trị hợp lệ do người học tự tạo

Trạng thái: kế hoạch kiểm thử; chưa tạo task, đổi audit policy hoặc thu log trên máy.
Các thao tác Windows dưới đây do người học thực hiện từng bước. Trợ lý chưa chạy chúng.

## Mục tiêu và nhãn

Tạo task lab có mục đích rõ ràng: xuất danh sách tiến trình của chính máy ra CSV.
Tên dự kiến SOC_Lab_ProcessInventory_Visible; chạy thủ công dưới tài khoản hiện tại;
Hidden bỏ chọn; không chọn Run with highest privileges; không tạo trigger định kỳ.
Không sử dụng SYSTEM hoặc task ẩn để dựng thử nghiệm này.

Nhãn benign cho hoạt động này dựa trên việc người học chủ động tạo task cho mục đích
kiểm kê trong lab, cùng cấu hình và đầu ra kiểm chứng được; không dựa riêng vào tên task.
Đây là một mẫu quản trị lab, không đại diện cho mọi task quản trị trong tổ chức.

## 1. Kiểm tra điều kiện ghi log (chỉ đọc)

Trong PowerShell:

```powershell
auditpol /get /subcategory:"Other Object Access Events"
```

Cần có Success hoặc Success and Failure. Nếu No Auditing/Failure-only, lỗi quyền hoặc
không nhận tên subcategory do ngôn ngữ Windows, dừng và gửi kết quả để xử lý bước ghi log
trước khi tạo task. Không tự suy ra rằng không có 4698 đồng nghĩa không tạo task.
Hướng dẫn này không thay đổi audit policy.

## 2. Tạo task trong Task Scheduler

Mở Task Scheduler từ Start, chọn Task Scheduler Library -> Create Task.

- General: tên SOC_Lab_ProcessInventory_Visible; mô tả mục đích lab/process inventory;
  giữ tài khoản của chính người học; chọn Run only when user is logged on; bỏ chọn
  Hidden và Run with highest privileges.
- Triggers: để trống, chỉ chạy theo yêu cầu.
- Actions -> New -> Start a program:
  - Program/script: C:\Windows\System32\cmd.exe
  - Add arguments:

```text
/c tasklist /fo csv > "D:\Build CV\windows-threat-hunting\data\raw\lab-process-inventory.csv" 2>&1
```

- Không cần điền Start in vì file đầu ra là đường dẫn tuyệt đối.
- Conditions: nếu dùng pin và task bị chặn bởi điều kiện AC, điều chỉnh điều kiện nguồn
  điện của riêng task lab hoặc cắm nguồn; ghi nhận cấu hình thực tế.
- Lưu task; ghi giờ tạo và chụp General/Actions để làm bằng chứng về chủ đích/cấu hình.

Quyền thực tế phụ thuộc tài khoản/token đang dùng; bỏ chọn highest privileges không
tự chứng minh tài khoản hiện tại không có quyền quản trị. Trong event, Subject là
tài khoản tạo task; Principal trong TaskContent là tài khoản chạy được cấu hình.

## 3. Chạy và kiểm tra đầu ra

Chọn task -> Run. Kiểm tra Last Run Time/Last Run Result, và file
data/raw/lab-process-inventory.csv. Không tạo task khác để ép số lượng detection.
Nếu chạy không thành công, ghi lỗi; không ghi nhận là đã thực thi thành công chỉ từ 4698.

## 4. Thu một sự kiện tạo task của chính bài thử

Event Viewer -> Windows Logs -> Security -> Filter Current Log: Event ID 4698,
thời gian gần lúc vừa tạo task. Dùng Find hoặc đọc XML để chọn đúng TaskName của task lab.
Kiểm tra Computer, SystemTime, EventRecordID, Subject và TaskContent.
Save Selected Events -> D:\Build CV\windows-threat-hunting\data\raw\case002-admin-visible.evtx.
Không xuất toàn bộ Security log nếu chỉ cần một event cho bài thử.

Lưu metadata: mục đích, ai chủ động tạo, thời gian, cấu hình thực tế, kết quả chạy và
đường dẫn event/output. Chưa có event thì chưa thực hiện được phép thử rule.
Log thật và CSV để ở data/raw (Git-ignored); cần làm sạch trước khi công khai.

## 5. Hunt và phân loại

Sau khi kiểm tra file EVTX đã thu:

```powershell
$adminEvtx = '.\data\raw\case002-admin-visible.evtx'
$case2Rule = '.\rules\custom\win_task_hidden_system_tasklist.yml'
$case2Mapping = '.\config\sigma-event-logs-case002.yml'
$adminRunDir = '.\reports\runs\case-002-admin-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
New-Item -ItemType Directory -Path $adminRunDir
.\tools\chainsaw\chainsaw.exe search -t 'Event.System.EventID: =4698' $adminEvtx --json --output "$adminRunDir\source-4698.json"
$LASTEXITCODE
.\tools\chainsaw\chainsaw.exe hunt $adminEvtx -s $case2Rule --mapping $case2Mapping --json --output "$adminRunDir\hunt.json"
$LASTEXITCODE
Get-Content -LiteralPath "$adminRunDir\hunt.json" -Raw
```

Yêu cầu đọc thành công sự kiện đúng task. Kỳ vọng hunt 0 và [], vì Hidden false
(và thường Principal không phải SYSTEM). Nếu có alert hoặc không có event, kiểm tra
dữ liệu/cấu hình trước khi đổi rule. Dùng mapping EVTX, không dùng mapping JSON.

Với mẫu có nguồn/nhãn hợp lệ: benign + không cảnh báo = true negative; benign + cảnh
báo = ứng viên false positive đối với mục tiêu ưu tiên hoạt động đáng ngờ, cần triage.
Một rule hành vi có thể khớp đúng hành vi nhưng gây cảnh báo không hữu ích trong ngữ
cảnh quản trị. Mẫu bị lỗi đọc không phải true negative.

Một mẫu cố ý không thỏa Hidden chưa đo được false-positive rate ngoài thực tế. Cần
thêm log từ các task đã được xác minh hợp lệ, có cả hoạt động inventory/background
giao thoa các dấu hiệu, từ các máy và cấu hình khác nhau. Không gán nhãn benign cho
sample tấn công chỉ bằng đổi TaskName, hoặc tự bịa bằng chứng phê duyệt. Không đổi rule
để ép mọi mẫu quản trị ra 0; đánh giá ngữ cảnh và hậu quả bỏ sót trước khi tinh chỉnh.

## References

- [Audit Other Object Access Events](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-other-object-access-events)
- [Event 4698](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698)
- [tasklist](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/tasklist)
