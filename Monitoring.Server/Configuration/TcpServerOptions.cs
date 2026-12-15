using System;
using System.Collections.Generic;

namespace Monitoring.Server.Configuration;

public sealed class TcpServerOptions
{
    public string IpAddress { get; set; } = "0.0.0.0";

    public int Port { get; set; } = 9000;

    public int MaxConcurrentClients { get; set; } = 100;

    public int MaxConcurrentMessages { get; set; } = 50;

    // Thời gian tối đa không nhận được dữ liệu từ Agent (phải lớn hơn max intervalSeconds = 60s).
    public int ClientTimeoutSeconds { get; set; } = 90;

    // Thời gian tối đa để hoàn thành một bản tin (chống Slowloris / slow-chunking).
    public int MaxFrameDurationSeconds { get; set; } = 15;

    // Kích thước tối đa một khung bản tin (mặc định 1 MiB).
    public int MaxFrameBytes { get; set; } = 1_048_576;

    // Bật nén Zlib (RFC 1950) trước khi mã hóa AES-256-GCM (áp dụng cả 2 chiều).
    public bool EnableCompression { get; set; } = true;

    // Chỉ nén khi payload JSON >= ngưỡng này (mặc định 256 bytes).
    public int CompressionMinBytes { get; set; } = 256;

    // Giới hạn dung lượng tối đa sau khi giải nén (mặc định 4 MiB, chống Zip Bomb).
    public int MaxDecompressedBytes { get; set; } = 4_194_304;

    // Độ lệch đồng hồ tối đa cho phép giữa Agent và Server (giây).
    public int ClockSkewSeconds { get; set; } = 300;

    // Thời hạn tối đa của một phiên ECDHE (giây) và ngưỡng số gói trước khi xoay vòng.
    public int SessionTtlSeconds { get; set; } = 900;

    public long SessionMaxFrames { get; set; } = 100_000;

    // Định danh và khóa bí mật RSA của Server (dùng để giải mã Uplink & ký Downlink).
    public string ServerKeyId { get; set; } = "server-v1";

    public string ServerPrivateKeyPath { get; set; } = "keys/server_private.pem";

    // Tự động đăng ký Agent mới bằng Enrollment Token qua kênh TCP mã hóa RSA.
    public bool EnableAutoEnrollment { get; set; } = true;

    public string EnrollmentToken { get; set; } = string.Empty;

    // Tệp lưu danh sách Agent đã tự đăng ký (tồn tại bền vững sau khi khởi động lại Server).
    public string DynamicRegistryPath { get; set; } = "keys/enrolled_agents.json";

    // Bảng đăng ký khóa công khai RSA tĩnh của từng Agent trong appsettings.json.
    public Dictionary<string, TrustedAgentKeyOptions> AgentKeyRegistry { get; set; }
        = new(StringComparer.OrdinalIgnoreCase);

    // Tùy chọn bọc thêm TLS 1.2/1.3 trên đường truyền TCP.
    public bool UseTls { get; set; } = false;

    public string CertificatePath { get; set; } = string.Empty;

    public string CertificatePassword { get; set; } = string.Empty;
}

public sealed class TrustedAgentKeyOptions
{
    public string KeyId { get; set; } = string.Empty;

    public string PublicKeyPath { get; set; } = string.Empty;

    public string Hostname { get; set; } = string.Empty;

    public bool Enabled { get; set; } = true;

    public DateTimeOffset? ValidUntilUtc { get; set; }
}
