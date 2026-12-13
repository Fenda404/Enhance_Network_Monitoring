Chạy lệnh sau một lần để sinh cặp khóa RSA-3072 phát triển cho cả Server và Agent:

    python generate_dev_keys.py

Các tệp khóa sẽ được tạo tại:
  - Monitoring.Agent/keys/agent_private.pem             (Khóa bí mật của Agent - bảo mật tuyệt đối)
  - Monitoring.Agent/keys/server_public.pem             (Khóa công khai của Server - mã hóa uplink & xác minh lệnh downlink)
  - Monitoring.Server/keys/server_private.pem           (Khóa bí mật của Server - bảo mật tuyệt đối)
  - Monitoring.Server/keys/agents/WEB-SRV-01_public.pem (Khóa công khai của Agent - xác minh uplink & mã hóa lệnh downlink)

KHÔNG commit các tệp .pem lên Git.
