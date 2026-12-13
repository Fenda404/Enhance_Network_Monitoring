# Realtime Network Monitoring — Protocol v2 (Authenticated ECDHE + AES-256-GCM + Zlib + RBAC)

Hệ thống giám sát mạng & tài nguyên thời gian thực gồm 4 project chính (`Monitoring.Shared`, `Monitoring.Agent`, `Monitoring.Server`, `Monitoring.WPF`) và 1 project kiểm thử (`Monitoring.Tests`).

## 1. Kiến trúc & Bảo mật truyền tải (Protocol v2)

- **Zero-Touch Auto-Enrollment (`REGISTER` / `REGISTER_ACK`, không nén):**
  - Đặt `"agentId": "AUTO"` trong `Monitoring.Agent/config.json` (kèm `enrollmentToken`).
  - Agent tự sinh khóa **RSA-3072** (`keys/agent_private.pem`), gửi `REGISTER` mã hóa RSA-OAEP-SHA256 + AES-256-GCM và ký PoP RSA-PSS-SHA256.
  - Server xác minh `EnrollmentToken` (`FixedTimeEquals`), cấp `AgentId`/`KeyId`, lưu khóa công khai vào `keys/agents/<AgentId>_public.pem` + `keys/enrolled_agents.json`.
- **Pha 1 — Authenticated ECDHE Handshake (`HELLO` ↔ `HELLO_ACK`, PFS):**
  - Trao đổi khóa tạm **ECDHE NIST P-256 (`secp256r1`)** định dạng SPKI Base64, xác thực 2 chiều bằng chữ ký **RSA-3072 PSS-SHA256** trên `transcriptHash`.
  - Dẫn xuất 72 bytes bằng **HKDF-SHA256** tách riêng 2 chiều (`K_a2s`, `K_s2a`, `ivSalt_a2s`, `ivSalt_s2a`) và hủy ngay khóa riêng ECDHE tạm khỏi RAM (`ZeroMemory`).
- **Pha 2 — Compress-then-Encrypt (`METRIC`, `HEARTBEAT`, `COMMAND`, `COMMAND_ACK`):**
  - Nén `zlib` (RFC 1950) khi payload JSON `>= 256 bytes`, chặn Zip Bomb tối đa **4 MiB**.
  - Mã hóa **AES-256-GCM** với Nonce 96-bit `ivSalt (4B) || seq (8B Big-Endian)` tăng đơn điệu chống Replay, AAD gắn ngữ cảnh `v2|dir|type|agentId|sessionId|seq|comp|ts`, đóng gói NDJSON 1 lớp Base64.
  - Xoay vòng khóa phiên (`ROTATE_SESSION`) tự động theo `ttlSeconds` (mặc định 900s), `100_000` gói hoặc theo lệnh từ WPF (ghi `AuditLog`: `AgentSessionRotated`).
- **Tính năng vận hành & giám sát:**
  - `HEARTBEAT` 5s độc lập chu kỳ `METRIC`, `POLL_NOW`, `PING_AGENT`, `SET_INTERVAL`, `Revoke Key`, `Delete Agent` (xóa DB + RAM state + đồng bộ SignalR `AgentDeleted`).
  - `Monitoring.Agent`: chạy `asyncio` đơn luồng (an toàn TLS 1.3), bộ đệm ngoại tuyến `buffer/offline_metrics.json` (tối đa 200 bản ghi), kiểm tra Layer 7 HTTP/HTTPS & hạn chứng chỉ SSL (`certWarnDays`).
  - `Monitoring.Server`: hàng đợi Webhook bất đồng bộ (`AlertWebhookQueue` + `AlertWebhookWorker`), JWT + RBAC (`Admin` / `Viewer`), Rate Limiting HTTP + tự động chặn IP TCP gửi sai quá 5 lần/phút trong 3 phút.
  - `Monitoring.WPF`: đăng nhập JWT (ẩn/khóa nút điều khiển với `Viewer`), SignalR qua header `Authorization: Bearer`, Top 10 ổn định + thanh cuộn dọc, xuất CSV chống Formula Injection.

## 2. Cấu hình bí mật & Khởi chạy lần đầu

1. **Tạo khóa RSA-3072 (không commit lên Git):**
   ```powershell
   cd Monitoring.Agent
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r Requirements.txt
   python generate_dev_keys.py
   ```
2. **Cấu hình bí mật từ `appsettings.example.json`:**
   - Sao chép `Monitoring.Server/appsettings.example.json` và `Monitoring.WPF/appsettings.example.json` (hoặc dùng biến môi trường / `.NET User Secrets` cho `ConnectionStrings:DefaultConnection`, `Security:DashboardApiKey`, `Security:JwtSecret`, `TcpServer:EnrollmentToken`).
3. **Database PostgreSQL (`MonitoringDB`):**
   - Server giữ nguyên lịch sử telemetry và chạy `MigrateAsync()` cho migration mới (bao gồm bảng `Users` với tài khoản dev `admin` / `Admin123!` và `viewer` / `Viewer123!`).
4. **Chạy hệ thống:**
   - Khởi động `Monitoring.Server` (HTTPS `:7029`, TCP `:9000`), `python Monitoring.Agent/Agent.py`, và `Monitoring.WPF`.

## 3. Triển khai trên máy ảo Windows 10

1. Cài Python 3.11+ và `pip install -r Requirements.txt`.
2. Chép 4 tệp: `Agent.py`, `Requirements.txt`, `config.json`, `keys/server_public.pem`.
3. Sửa `"serverHost"` trong `config.json` thành IP máy chạy `Monitoring.Server`, giữ `"agentId": "AUTO"` và `"enrollmentToken"` khớp Server, mở cổng TCP `9000` trên Firewall máy Server rồi chạy `python Agent.py`.

## 4. Kiểm thử & Giả lập tải

```powershell
# Chạy bộ unit test xUnit (.NET 8)
dotnet test Monitoring.Tests\Monitoring.Tests.csproj

# Giả lập 15 Agent đồng thời + tiêm sự cố & đo benchmark nén Zlib
cd Monitoring.Agent
python simulate_agents.py --agents 15 --rounds 3 --inject-fault
```
