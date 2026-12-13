# CASE-001: sửa precondition mapping cho Event 1102

Trạng thái: baseline đã kiểm tra 0 detection; lượt chỉnh đầu tiên đã xác minh 1 detection
nhưng sửa nhầm vị trí. Người học đã khôi phục security-mitigations và sửa đúng block
security; diff của file đã lưu đã được kiểm tra. Lượt hunt-clean-20261212-205854 đã xác
minh 1 detection đúng Event 1102 / RecordID 452811; ảnh người học cung cấp thể hiện
mã thoát 0. Kiểm thử âm tính trên file scheduled-task cũng đã đạt: search 4698 có
1 kết quả, hunt rule xóa log có 0 detection, JSON [] và mã thoát 0.
Đây là hai kiểm thử mẫu, chưa đo false-positive rate.
Xem báo cáo CASE-001.

## Nguyên nhân

Rule Sigma yêu cầu EventID 1102 và Provider_Name Microsoft-Windows-Eventlog.
Mapping mặc định thêm điều kiện cho logsource.service security chỉ nhận Provider
Microsoft-Windows-Security-Auditing. Sự kiện 1102 không thỏa cả hai điều kiện đó.

## 1. Sao chép mapping và giấy phép

Từ thư mục gốc project, trong PowerShell:

```powershell
Copy-Item -LiteralPath '.\tools\chainsaw\mappings\sigma-event-logs-all.yml' -Destination '.\config\sigma-event-logs-case001.yml'
Copy-Item -LiteralPath '.\tools\chainsaw\LICENCE' -Destination '.\config\chainsaw-LICENCE.txt'
notepad.exe '.\config\sigma-event-logs-case001.yml'
```

Nếu file đích đã tồn tại, mở và kiểm tra nó trước thay vì sao chép đè thay đổi cũ.
Mapping là bản sửa từ Chainsaw 2.18.1 (GPL-3.0); giữ nguồn, giấy phép và ghi chú thay đổi.
Nguồn: WithSecureOpenSource/chainsaw, bản phát hành v2.18.1, đường dẫn
`mappings/sigma-event-logs-all.yml`. Bản gốc vẫn nằm trong tools và không bị chỉnh.

## 2. Chỉ sửa đúng block security

Tìm block này bên trong extensions -> preconditions:

```yaml
    - for:
        logsource.service: security
      filter:
        Provider: Microsoft-Windows-Security-Auditing
```

Thay bằng:

```yaml
    # CASE-001 local change: permit the Eventlog provider for Security Event 1102.
    - for:
        logsource.service: security
      filter:
        - Provider: Microsoft-Windows-Security-Auditing
        - Provider: Microsoft-Windows-Eventlog
          int(EventID): 1102
```

Giữ đúng thụt lề bằng dấu cách, không dùng tab. Các nhánh có dấu '-' là OR; các điều
kiện trong một nhánh là AND. Nhánh thứ hai chỉ thêm provider Eventlog cho 1102,
không mở rộng sang mọi event của provider đó. Giữ các block và field mappings khác.
Chú ý `security-mitigations` là một nguồn khác, không phải block cần sửa. Nó phải giữ:

```yaml
    - for:
        logsource.service: security-mitigations
      filter:
        Provider: Microsoft-Windows-Security-Mitigations
```

Sau khi chỉnh, so sánh với bản gốc:

```powershell
git diff --no-index -- tools/chainsaw/mappings/sigma-event-logs-all.yml config/sigma-event-logs-case001.yml
```

Diff chỉ nên đổi filter của đúng block `logsource.service: security` (và comment mô tả).
Với lệnh diff này, mã thoát 1 nghĩa là hai file có khác biệt, không phải hunt thất bại.
Không sửa selection trong Sigma chỉ để ép ra detection; đây là lỗi precondition.
Bản sửa tập trung vào 1102 và chưa chứng minh hỗ trợ nhánh legacy 517 hoặc mọi rule khác.

## 3. Chạy lại với mapping tùy chỉnh

```powershell
$evtx = '.\data\raw\evtx-attack-samples\DE_1102_security_log_cleared.evtx'
$rule = '.\tools\sigma\rules\windows\builtin\security\win_security_audit_log_cleared.yml'
$mappingFixed = '.\config\sigma-event-logs-case001.yml'
$fixedDir = '.\reports\runs\case-001-hunt-fixed-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
New-Item -ItemType Directory -Path $fixedDir
.\tools\chainsaw\chainsaw.exe hunt $evtx -s $rule --mapping $mappingFixed --json --output "$fixedDir\hunt-fixed.json"
$LASTEXITCODE
Get-Content -LiteralPath "$fixedDir\hunt-fixed.json" -Raw
```

Kỳ vọng: exit code 0, 1 rule và 1 detection trên 1 document. Đây là tiêu chí để kiểm
chứng, chưa phải kết quả đã đạt. Nếu lỗi hoặc vẫn 0, giữ nguyên output và kiểm tra
cấu hình thực tế trước khi thay đổi tiếp; không bỏ qua lỗi bằng --skip-errors.

## 4. Đối chiếu sau khi chạy

- Bản ghi nguồn phải là EventID 1102, EventRecordID 452811, host PC01.example.corp.
- Timestamp phải tương ứng 2019-03-19T23:35:07.5242021Z (công cụ có thể đổi cách hiển thị).
- Rule upstream: Security Eventlog Cleared, ID d99b79d2-0a6f-4f46-ad8b-260b6e17f982.
- Giữ baseline và kết quả mới ở hai thư mục riêng. Một detection chứng minh rule khớp
  dữ liệu này, chưa chứng minh tấn công, độ bao phủ hay tỷ lệ false positive.
- Sau khi xác nhận, bổ sung kết quả và ảnh người học cung cấp vào báo cáo case.
