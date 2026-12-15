# Sửa mapping cho Event 1102

Baseline dùng mapping mặc định trả về 0 alert dù file có một Event 1102. Sau khi
sửa đúng block Security, kết quả là một alert trên Record 452811, exit code 0.
Mẫu scheduled-task dùng làm đối chứng cho rule này trả về `[]`, exit code 0.
Ảnh 09–12 và [CASE-001](../reports/case-001-security-log-clearing.md) lưu kết quả.

## Nguyên nhân

Sigma yêu cầu `Provider_Name: Microsoft-Windows-Eventlog`, nhưng precondition
của mapping cho `logsource.service: security` chỉ nhận Security-Auditing.
Bản ghi 1102 vì thế bị loại trước khi xét rule.

## Thay đổi

Bản sửa nằm ở `config/sigma-event-logs-case001.yml`. File gốc trong
`tools/chainsaw/mappings/` được giữ nguyên. Mapping được sửa từ Chainsaw 2.18.1;
xem [NOTICE](../NOTICE) và `config/chainsaw-LICENCE.txt` để biết nguồn/giấy phép GPL.

Trong `extensions -> preconditions`, block Security ban đầu là:

```yaml
    - for:
        logsource.service: security
      filter:
        Provider: Microsoft-Windows-Security-Auditing
```

Bản sửa thêm một nhánh Eventlog giới hạn ở 1102:

```yaml
    - for:
        logsource.service: security
      filter:
        - Provider: Microsoft-Windows-Security-Auditing
        - Provider: Microsoft-Windows-Eventlog
          int(EventID): 1102
```

Hai nhánh là OR; điều kiện trong mỗi nhánh là AND. Dùng dấu cách để thụt lề.
Giữ nguyên block `security-mitigations` vì đó là logsource khác.

So sánh với bản gốc:

```powershell
git diff --no-index -- tools/chainsaw/mappings/sigma-event-logs-all.yml config/sigma-event-logs-case001.yml
```

Diff gồm thay đổi filter và comment ghi nguồn. Với lệnh này, exit code 1 chỉ báo
hai file khác nhau. Nhánh legacy 517 chưa được kiểm thử bằng bản sửa này.

## Chạy lại

Từ thư mục gốc repo:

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

Kiểm tra exit code 0 và đúng một alert với:

- EventID 1102, RecordID 452811, host PC01.example.corp.
- UTC `2019-03-19T23:35:07.5242021Z`.
- Rule **Security Eventlog Cleared**, UUID `d99b79d2-0a6f-4f46-ad8b-260b6e17f982`.

Giữ kết quả mới ở thư mục riêng. Nếu có lỗi đọc, xử lý lỗi trước khi kết luận về
số alert. Một mẫu khớp chưa đủ để kết luận tấn công hoặc đo false-positive rate.
