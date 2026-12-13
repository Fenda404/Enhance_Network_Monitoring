# Bản cập nhật Realtime-NetworkMonitoring

## Các nâng cấp đã tích hợp đầy đủ trong gói này

1. **Nén gói tin Zlib (RFC 1950) trước khi mã hóa (cả 2 chiều Uplink & Downlink):**
   - Luồng gửi: `JSON -> Zlib -> AES-256-GCM (AAD gắn kèm thuật toán nén) -> RSA-OAEP-SHA256 -> RSA-PSS-SHA256`.
   - Luồng nhận: `Verify RSA-PSS -> Decrypt RSA-OAEP -> Decrypt AES-256-GCM -> Decompress Zlib (chặn Zip Bomb 4 MiB) -> JSON`.
   - Tương thích ngược với gói tin chưa có trường `compression`; tự động bỏ qua nén với gói `REGISTER` hoặc gói nhỏ hơn `256 bytes`.

2. **Tách gói `HEARTBEAT` nhẹ độc lập với chu kỳ `METRIC`:**
   - `Agent.py` gửi `HEARTBEAT` mã hóa định kỳ mỗi `5s` (`heartbeatIntervalSeconds`).
   - Server (`MonitoringService.ProcessHeartbeatAsync`) cập nhật `LastSeen` và khôi phục `OFFLINE -> ONLINE` mà không ghi rác bảng `Metrics`, giải quyết triệt để lỗi báo giả `AGENT_OFFLINE` khi chỉnh `SET_INTERVAL` lên 30s–60s.

3. **Tự động cấp phát `AgentId` & `KeyId` (`"AUTO"`):**
   - `Monitoring.Agent/config.json` mặc định `"agentId": "AUTO"`, `"keyId": "AUTO"`.
   - Server tự sinh mã duy nhất dạng `AGT-<HOSTNAME>-<6HEX>`, trả về trong `REGISTER_ACK` mã hóa và Agent lưu vết vào `keys/.enrolled` gắn với mã băm khóa riêng.

4. **Phản hồi rõ ràng khi xung đột khóa & Thu hồi khóa trực tiếp (`Revoke Key`):**
   - Server trả gói `REGISTER_ACK (REJECTED)` mã hóa khi phát hiện trùng `AgentId` khác khóa, gắn cảnh báo `SECURITY` đúng `AgentId` lên Dashboard, và Agent dừng lại in hướng dẫn khắc phục thay vì retry vô hạn.
   - Bổ sung API `DELETE /api/agents/{agentId}/key` và nút **`Revoke Key`** trực tiếp trên `Monitoring.WPF` (xóa khóa, xóa cache RAM, ngắt tức thì phiên TCP, ghi `AuditLogs` mà không cần khởi động lại Server).

5. **Các bản vá lỗi & tối ưu đóng gói khác:**
   - Sửa đơn vị cảnh báo `NETWORK_LATENCY` từ `%` sang `ms` trong `MonitoringService.cs`.
   - Vá lỗi cắt ngắn timeout 1s trong `read_single_ascii_frame`, lỗi không xả dòng lỗi trong `command_receiver_loop`, và khởi tạo `previous_net` trong `Agent.py`.
   - Xóa cấu hình trùng `HeartbeatIntervalSeconds`/`AgentOfflineThresholdSeconds` trong mục `Monitoring` của `appsettings.json`.
   - Đã loại bỏ các thư mục rác `.git/`, `.vs/`, `bin/`, `obj/` giúp dung lượng nhẹ gọn.

## Hướng dẫn chạy nhanh
1. Đảm bảo PostgreSQL đang chạy và chuỗi kết nối trong `Monitoring.Server/appsettings.json` khớp máy bạn.
2. Chạy `Monitoring.Server` (Visual Studio hoặc `dotnet run --project Monitoring.Server`).
3. Chạy `Monitoring.Agent`: `python Monitoring.Agent/Agent.py` (cặp khóa dev của Server đã sẵn sàng; Agent sẽ tự sinh khóa riêng RSA-3072 và nhận `AgentId` tự động).
4. Chạy `Monitoring.WPF` để theo dõi realtime, thử lệnh `SET_INTERVAL = 60`, `POLL_NOW`, `PING_AGENT` và nút `Revoke Key`.
5. *Lưu ý khi đẩy lên Git / triển khai thực tế:* Chạy lại `python Monitoring.Agent/generate_dev_keys.py` để tạo cặp khóa mới và không commit các file `*.pem`.

## Bổ sung vòng đời quản lý Agent & tối ưu Dashboard tổng (v2)

6. **Hoàn thiện vòng đời quản lý Agent (`Revoke Key` & `Delete Agent`):**
   - Làm mềm API `DELETE /api/agents/{agentId}/key`: không trả lỗi `404 Not Found` nếu khóa đã bị thu hồi trước đó mà máy chủ vẫn còn trong PostgreSQL.
   - Bổ sung API `DELETE /api/agents/{agentId}` và nút **`🗑 Delete Agent`** trên `Monitoring.WPF` để xóa hẳn các máy chủ `OFFLINE` cũ cùng toàn bộ cảnh báo và lịch sử metric khỏi cơ sở dữ liệu (giữ nguyên toàn bộ lịch sử của các máy đang vận hành khi khởi động lại Server).

7. **Giới hạn Top 10 & thanh cuộn (Scrollbar) trên Dashboard tổng (`Performance Overview`):**
   - Giới hạn hiển thị tối đa **10 mục** ở cả hai bảng **Monitored Nodes** (`OverviewAgents`) và **Live Incidents & Alerts** (`OverviewAlerts`) trên màn hình tổng quan để tránh kéo dài trang khi có nhiều cảnh báo/node.
   - Cố định chiều cao vùng bảng dưới (`285px`) và bật thanh cuộn dọc (`VerticalScrollBarVisibility="Visible"`) ngay bên trong từng bảng (danh sách đầy đủ vẫn xem toàn bộ tại các tab `Nodes & Services` và `Alerts & Security`).
