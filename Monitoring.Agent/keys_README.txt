Cấu hình khóa RSA-3072 giữa Monitoring.Server và Monitoring.Agent:

1. Khóa của Server (tạo bằng OpenSSL hoặc bộ cài đặt Monitoring.Installer.Server):
   - Monitoring.Server/keys/server_private.pem   (Khóa bí mật RSA-3072 của Server - KHÔNG commit lên Git)
   - Monitoring.Agent/keys/server_public.pem     (Khóa công khai RSA-3072 tương ứng của Server)

2. Khóa của từng Agent:
   - Monitoring.Agent/keys/agent_private.pem     (Tự động sinh khi chạy Agent lần đầu nếu chưa có)
   - Để tạo mới private key cho phiên Agent khác trên máy đích:
       python Agent.py --gen-key-only
     hoặc chạy trực tiếp với key mới và xóa cache định danh cũ:
       python Agent.py --new-key

3. Chứng chỉ TLS (khi UseTls = true):
   - Server: Monitoring.Server/certs/server_tls.pfx
   - Agent & WPF: certs/monitoring_ca.crt

LƯU Ý BẢO MẬT: KHÔNG commit các tệp *.pem, *.pfx, *.crt, *.key hoặc enrolled_agents.json lên Git.
