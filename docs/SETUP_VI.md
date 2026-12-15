# Cài đặt Project 1

Cần Windows x64, Python 3.11 và Git. Chạy PowerShell từ thư mục gốc repo:

```powershell
.\scripts\bootstrap.ps1
.\.venv\Scripts\python.exe scripts/check_environment.py
.\.venv\Scripts\python.exe -m pip check
```

Bootstrap tạo `.venv`, cài thư viện và tải công cụ/dữ liệu theo phiên bản, SHA-256
trong các file lock. Script không đổi PATH, cài dịch vụ hay bật audit policy.
Nếu PowerShell chặn script, có thể dùng `-ExecutionPolicy Bypass` cho phiên chạy đó.

| Thành phần | Vị trí | Công dụng |
| --- | --- | --- |
| Python 3.11 | `.venv/Scripts/python.exe` | Chạy ứng dụng và test |
| Chainsaw 2.18.1 | `tools/chainsaw/` | Đọc EVTX và chạy Sigma |
| Mapping của project | `config/mappings/` | Ánh xạ trường EVTX/JSON |
| Hayabusa 4.5.2 | `tools/hayabusa/` | Đối chiếu timeline bằng `dfir-timeline` |
| SigmaHQ | `tools/sigma/` | Rule tham khảo, tải riêng |
| Streamlit, Pandas | `.venv` | Dashboard và xử lý dữ liệu |
| PyYAML, jsonschema | `.venv` | Đọc YAML, kiểm tra JSON |
| pytest, Ruff | `.venv` | Kiểm thử và kiểm tra code |

Năm file EVTX công khai nằm trong `data/raw/evtx-attack-samples/` sau khi cài.
Không cần activate `.venv` nếu dùng đường dẫn Python như trên. Trong VS Code,
chọn interpreter `.venv/Scripts/python.exe`.

## Chạy demo

```powershell
.\.venv\Scripts\python.exe -m wth demo
.\scripts\dashboard.ps1
```

Mở http://127.0.0.1:8501, chọn run và xem các tab Alerts, UTC timeline, Evidence,
Export. Demo dùng dữ liệu synthetic; các case thật trong bài được phân tích từ EVTX công khai.

## Kiểm thử

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m ruff check src app scripts tests
```

Test mẫu quản trị local sẽ skip nếu máy chưa có capture riêng. Xem
[hướng dẫn thu mẫu](CASE002_BENIGN_TEST_VI.md) khi cần tái hiện.

## Đưa lên GitHub

Giữ code, tài liệu, dữ liệu synthetic và các file lock. Log thô, công cụ tải về,
`.venv`, cache, `.env` và kết quả chạy được Git-ignore. Xem
[hướng dẫn GitHub](GITHUB_RELEASE_VI.md) và [phạm vi giấy phép](LICENSING.md).
