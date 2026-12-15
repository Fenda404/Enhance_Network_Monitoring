# Hệ thống Giám sát Mạng Thời gian thực (Realtime Network Monitoring)

**Nhóm 1 - Đề tài 1**

Hệ thống giám sát tài nguyên, dịch vụ TCP và tiến trình mạng theo thời gian thực dựa trên kiến trúc Client–Server bảo mật nhiều lớp:

- **Lớp truyền tải TLSv1.2+**: Bảo vệ kênh TCP giữa `Monitoring.Agent` và `Monitoring.Server` (cổng mặc định `9000`).
- **Giao thức Protocol v2 (ECDHE-P256 + HKDF-SHA256 + RSA-3072 PSS + AES-256-GCM)**: Trao đổi khóa phiên có Perfect Forward Secrecy (PFS), nén ZLIB tùy chọn và mã hóa xác thực AEAD trên từng khung dữ liệu NDJSON.
- **Auto-Enrollment & Ràng buộc danh tính**: Tự động cấp phát `AgentId` và ràng buộc cặp khóa RSA-3072 kèm `Hostname` để tránh trùng lặp định danh khi nhân bản máy ảo hoặc đổi phiên Agent.

---

## Cấu trúc Mã nguồn

| Thành phần | Công nghệ | Vai trò |
|---|---|---|
| `Monitoring.Shared` | .NET 8 Class Library | DTO dùng chung, hằng số và cấu trúc dữ liệu API/SignalR |
| `Monitoring.Server` | ASP.NET Core 8 + EF Core + Npgsql + SignalR | TCP Server nhận telemetry (`:9000`), REST API (`:7029` HTTPS / `:5224` HTTP), đánh giá cảnh báo và lưu PostgreSQL |
| `Monitoring.Web` | ASP.NET Core 8 Razor/Static Web + Reverse Proxy | Dashboard web host mọi địa chỉ (`http://0.0.0.0:5173`), giao tiếp `Monitoring.Server` |
| `Monitoring.WPF` | .NET 8 WPF Desktop (Windows) | Dashboard desktop thời gian thực kết nối REST API & SignalR Hub |
| `Monitoring.Agent` | Python 3 + `psutil` + `pycryptodome` | Thu thập CPU, RAM, Disk, Network, Services, Processes, hỗ trợ Offline Buffer |
| `Installers/Monitoring.Installer.Server` | .NET 8 WPF Installer | Trình cài đặt Server/Web/WPF kèm sinh chứng chỉ TLS & cấu hình |
| `Installers/Monitoring.Installer.Agent` | .NET 8 WPF Installer | Trình cài đặt Agent (đóng gói kèm `MonitoringAgent.exe`, CA cert & tùy chọn sinh private key mới) |

---

## Yêu cầu Môi trường (Chạy từ Mã nguồn)

- **.NET SDK 8.0** (Desktop Runtime 8.0 trên Windows để chạy `Monitoring.WPF` và `Installers`)
- **PostgreSQL** (mặc định `Host=localhost;Port=5432;Database=MonitoringDB`)
- **Python 3.10+** và các gói trong `Monitoring.Agent/Requirements.txt`:
  ```bash
  pip install -r Monitoring.Agent/Requirements.txt
  ```

---

## Thiết lập Khóa & Chứng chỉ trước khi chạy

Các tệp khóa và chứng chỉ (`.pem`, `.pfx`, `.crt`, `.key`, `enrolled_agents.json`) không được đưa lên Git vì lý do bảo mật. Trước khi chạy hệ thống với `UseTls: true`:

1. Chuẩn bị cặp khóa RSA-3072 cho Server (`Monitoring.Server/keys/server_private.pem`) và đặt khóa công khai tương ứng tại `Monitoring.Agent/keys/server_public.pem`.
2. Chuẩn bị chứng chỉ TLS (`Monitoring.Server/certs/server_tls.pfx`) khớp với `TcpServer:CertificatePassword` trong `Monitoring.Server/appsettings.json`, và chứng chỉ CA tin cậy tại `certs/monitoring_ca.crt` cho `Monitoring.Agent` / `Monitoring.WPF`.
3. Kiểm tra chuỗi kết nối PostgreSQL trong `Monitoring.Server/appsettings.json` (`ConnectionStrings:DefaultConnection`).

---

## Hướng dẫn Chạy từ Mã nguồn

### 1. Chạy Server (`Monitoring.Server`)
```bash
dotnet run --project Monitoring.Server/Monitoring.Server.csproj
```
- TCP Agent Listener: `0.0.0.0:9000` (TLSv1.2+)
- REST API & SignalR Hub: `https://*:7029` và `http://*:5224`

### 2. Chạy Web Dashboard (`Monitoring.Web`)
```bash
dotnet run --project Monitoring.Web/Monitoring.Web.csproj
```
- Giao diện Web lắng nghe tại `http://0.0.0.0:5173`.

### 3. Chạy Desktop Dashboard (`Monitoring.WPF` - Windows)
```bash
dotnet run --project Monitoring.WPF/Monitoring.WPF.csproj
```

### 4. Chạy Agent (`Monitoring.Agent`)
Chỉnh `serverHost`, `serverPort` và `enrollmentToken` trong `Monitoring.Agent/config.json`, sau đó chạy:
```bash
python Monitoring.Agent/Agent.py
```
- **Tạo private key mới cho phiên Agent khác** (tránh dùng lại khóa/định danh cũ khi copy giữa các máy):
  ```bash
  python Monitoring.Agent/Agent.py --new-key
  ```
- **Chỉ sinh sẵn `keys/agent_private.pem` mới rồi thoát**:
  ```bash
  python Monitoring.Agent/Agent.py --gen-key-only
  ```

---

## Quy ước Git

- Repo chỉ lưu **mã nguồn sạch** (không chứa `bin/`, `obj/`, `.vs/`, `release/`, `payload.zip`, file `.exe`, `.zip`, `.docx`, `.pdf`, hay khóa/chứng chỉ thực tế).
- Khi cần đóng gói bộ cài đặt trên Windows, chạy `Installers` sau khi tạo `payload.zip` tương ứng cho Server và Agent.
