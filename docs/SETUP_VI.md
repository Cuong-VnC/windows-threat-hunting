# Môi trường Project 1

Phạm vi hiện tại: chỉ chuẩn bị môi trường và cài công cụ. Chưa triển khai rule tự viết,
dashboard, bộ kiểm thử detection hoặc báo cáo điều tra.

## Các công cụ đã chuẩn bị

| Thành phần | Vị trí | Mục đích khi bắt đầu lab |
| --- | --- | --- |
| Python 3.11 | `.venv/Scripts/python.exe` | Viết và chạy code trong môi trường riêng |
| Chainsaw 2.18.1 | `tools/chainsaw/chainsaw.exe` | Đọc EVTX, tìm kiếm và chạy Sigma |
| Chainsaw mapping | `tools/chainsaw/mappings/` | Ánh xạ trường log cho Sigma |
| Hayabusa 4.5.2 | `tools/hayabusa/` | Dựng timeline đối chiếu |
| SigmaHQ | `tools/sigma/` | Tham khảo rule cộng đồng, giữ riêng với rule tự viết |
| Streamlit, Pandas | Trong `.venv` | Chuẩn bị cho giao diện và xử lý dữ liệu |
| PyYAML, jsonschema | Trong `.venv` | Đọc YAML và kiểm tra schema JSON |
| pytest, Ruff | Trong `.venv` | Kiểm thử và kiểm tra chất lượng code sau này |

`data/raw/evtx-attack-samples/` có ba log công khai: Security log cleared, scheduled task,
và account creation; kèm giấy phép nguồn. Các file này là đầu vào, chưa phải kết quả lab.

## Kiểm tra môi trường

Trong PowerShell:

```powershell
Set-Location 'D:\Build CV\windows-threat-hunting'
.\.venv\Scripts\python.exe scripts/check_environment.py
.\.venv\Scripts\python.exe -m pip check
```

Không bắt buộc activate `.venv`. Trong VS Code, mở chính thư mục project và chọn
interpreter `.venv\Scripts\python.exe` nếu chưa được nhận diện tự động.
Python đang cài qua Microsoft Store: khi chạy qua Codex, sandbox có thể chặn interpreter;
lúc đó dùng cơ chế cấp quyền của ứng dụng. Đây không phải lỗi thiếu Python trong `.venv`.

## Dựng lại môi trường

```powershell
.\scripts\bootstrap.ps1
```

Script không thay đổi PATH hệ thống, không cài dịch vụ và không bật audit policy/Sysmon.
Các công cụ nằm trong project. Khi cần ghi log của riêng mình, sẽ chuẩn bị Windows lab
và cấu hình logging ở bước riêng.

## Chuẩn bị đưa lên GitHub

Repo chỉ chứa hướng dẫn, cấu hình, script cài đặt và sau này là sản phẩm do mình viết.
Không add `.venv/`, `tools/`, `data/raw/`, `.cache/`, `.env` hoặc `reports/runs/`.
Giữ `config/assets.lock.json` và `requirements.lock.txt` để người khác dựng lại môi trường.
Phần đóng góp riêng dùng GPL-3.0-only; xem LICENSE, NOTICE và docs/LICENSING.md.
Mapping/dữ liệu/công cụ bên thứ ba giữ điều khoản tương ứng; chưa công khai repo.

Lưu ý khi bắt đầu lab: bản Hayabusa này dùng `dfir-timeline`, thay cho ví dụ
`csv-timeline` trong một số hướng dẫn cũ. Với Chainsaw, cần kiểm tra mapping theo
provider/channel thực tế; không kết luận an toàn chỉ vì một rule không có kết quả.
