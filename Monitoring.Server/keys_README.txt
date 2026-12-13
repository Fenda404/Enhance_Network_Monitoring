Thư mục khóa RSA của Monitoring.Server:
  - keys/server_private.pem             (Khóa bí mật RSA-3072 của Server)
  - keys/agents/<AgentId>_public.pem    (Khóa công khai RSA-3072 của từng Agent)

Chạy `python generate_dev_keys.py` trong thư mục `Monitoring.Agent` để tạo tự động cho môi trường dev.
KHÔNG commit khóa bí mật lên Git.
