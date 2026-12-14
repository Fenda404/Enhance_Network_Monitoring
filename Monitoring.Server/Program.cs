using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.OpenApi.Models;

using Monitoring.Server.Configuration;
using Monitoring.Server.Data;
using Monitoring.Server.Entities;
using Monitoring.Server.Hubs;
using Monitoring.Server.Notifications;
using Monitoring.Server.Security;
using Monitoring.Server.Services;
using Monitoring.Server.Workers;

var builder = WebApplication.CreateBuilder(args);

// ==========================================
// 1. DATABASE - POSTGRESQL
// ==========================================

var connectionString =
    builder.Configuration.GetConnectionString("DefaultConnection");

if (string.IsNullOrWhiteSpace(connectionString))
{
    throw new InvalidOperationException(
        "Connection string 'DefaultConnection' is missing.");
}

builder.Services.AddDbContext<MonitoringDbContext>(options =>
{
    options.UseNpgsql(connectionString);
});

// ==========================================
// 2. CONTROLLERS & SWAGGER
// ==========================================

builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();

builder.Services.AddSwaggerGen(options =>
{
    options.SwaggerDoc("v1", new OpenApiInfo
    {
        Title = "Network Monitoring API",
        Version = "v1",
        Description = "Bidirectional RSA-Hybrid Network Monitoring System API"
    });
    options.AddSecurityDefinition("Bearer", new OpenApiSecurityScheme
    {
        Description = "Enter the Dashboard API key as a Bearer token.",
        Name = "Authorization",
        In = ParameterLocation.Header,
        Type = SecuritySchemeType.Http,
        Scheme = "bearer",
        BearerFormat = "API key"
    });
    options.AddSecurityRequirement(new OpenApiSecurityRequirement
    {
        {
            new OpenApiSecurityScheme
            {
                Reference = new OpenApiReference
                {
                    Type = ReferenceType.SecurityScheme,
                    Id = "Bearer"
                }
            },
            Array.Empty<string>()
        }
    });
});

// ==========================================
// 3. SIGNALR & AUTHENTICATION
// ==========================================

builder.Services.AddSignalR();
builder.Services.AddSingleton<MonitoringNotificationService>();

builder.Services.AddSingleton<JwtTokenService>();

builder.Services.AddAuthentication("DashboardApiKey")
    .AddScheme<AuthenticationSchemeOptions, ApiKeyAuthenticationHandler>(
        "DashboardApiKey", _ => { });

builder.Services.AddAuthorization();

builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;

    options.AddPolicy("AuthLoginPolicy", context =>
        RateLimitPartition.GetFixedWindowLimiter(
            partitionKey: context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            factory: _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 10,
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0
            }));

    options.AddPolicy("ControlPolicy", context =>
        RateLimitPartition.GetFixedWindowLimiter(
            partitionKey: context.User?.Identity?.Name
                ?? context.Connection.RemoteIpAddress?.ToString()
                ?? "unknown",
            factory: _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 30,
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0
            }));

    options.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(context =>
        RateLimitPartition.GetFixedWindowLimiter(
            partitionKey: context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            factory: _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 240,
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0
            }));
});

// ==========================================
// 4. WEBHOOK, AUDIT & MONITORING SERVICES
// ==========================================

builder.Services.Configure<WebhookOptions>(
    builder.Configuration.GetSection("Notifications:Webhook"));
builder.Services.AddHttpClient("AlertWebhook", client =>
{
    client.Timeout = TimeSpan.FromSeconds(8);
});
builder.Services.AddSingleton<AlertWebhookQueue>();
builder.Services.AddScoped<AlertWebhookNotifier>();
builder.Services.AddHostedService<AlertWebhookWorker>();
builder.Services.AddScoped<AuditLogService>();

builder.Services.AddSingleton<AgentStatusService>();

builder.Services.Configure<AlertOptions>(
    builder.Configuration.GetSection("Alert"));
builder.Services.AddScoped<AlertService>();
builder.Services.AddScoped<MonitoringService>();

builder.Services.Configure<MonitoringRetentionOptions>(
    builder.Configuration.GetSection("Monitoring"));

// ==========================================
// 5. BIDIRECTIONAL RSA-HYBRID TCP SERVER
// ==========================================

builder.Services.Configure<TcpServerOptions>(
    builder.Configuration.GetSection("TcpServer"));

builder.Services.AddSingleton<AgentKeyRegistryStore>();
builder.Services.AddSingleton<RsaHybridEnvelopeService>();
builder.Services.AddSingleton<AgentConnectionRegistry>();
builder.Services.AddSingleton<TcpIpSecurityTracker>();
builder.Services.AddSingleton<TcpClientHandler>();

// ==========================================
// 6. BACKGROUND WORKERS
// ==========================================

// Nạp trạng thái Agent từ PostgreSQL vào RAM trước khi mở TCP Listener.
builder.Services.AddHostedService<AgentRuntimeStateLoader>();
builder.Services.AddHostedService<AgentOfflineWorker>();
builder.Services.AddHostedService<MetricRetentionWorker>();
builder.Services.AddHostedService<TcpListenerService>();

// ==========================================
// 7. CORS CONFIGURATION
// ==========================================

var allowedOrigins = builder.Configuration
    .GetSection("Cors:AllowedOrigins")
    .Get<string[]>() ?? Array.Empty<string>();

var allowAnyOrigin = builder.Configuration.GetValue("Cors:AllowAnyOrigin", false)
    || allowedOrigins.Contains("*");

if (!allowAnyOrigin && allowedOrigins.Length == 0)
{
    throw new InvalidOperationException(
        "No CORS origins have been configured.");
}

builder.Services.AddCors(options =>
{
    options.AddPolicy("DashboardCors", policy =>
    {
        if (allowAnyOrigin)
        {
            policy.SetIsOriginAllowed(_ => true);
        }
        else
        {
            policy.WithOrigins(allowedOrigins);
        }

        policy
            .AllowAnyHeader()
            .AllowAnyMethod()
            .AllowCredentials();
    });
});

// ==========================================
// 8. BUILD & HTTP PIPELINE
// ==========================================

var app = builder.Build();

await using (var scope = app.Services.CreateAsyncScope())
{
    var db = scope.ServiceProvider.GetRequiredService<MonitoringDbContext>();
    try
    {
        await db.Database.MigrateAsync();
    }
    catch (Npgsql.PostgresException ex) when (ex.SqlState == "3D000")
    {
        var csb = new Npgsql.NpgsqlConnectionStringBuilder(connectionString);
        string targetDb = csb.Database ?? "MonitoringDB";
        csb.Database = "postgres";
        await using (var adminConn = new Npgsql.NpgsqlConnection(csb.ConnectionString))
        {
            await adminConn.OpenAsync();
            await using var cmd = adminConn.CreateCommand();
            string safeDb = targetDb.Replace("\"", "\"\"");
            cmd.CommandText = $"CREATE DATABASE \"{safeDb}\"";
            await cmd.ExecuteNonQueryAsync();
        }
        await db.Database.MigrateAsync();
    }

    if (!await db.Users.AnyAsync())
    {
        db.Users.AddRange(
            new UserEntity
            {
                Username = "admin",
                PasswordHash = JwtTokenService.HashPassword("Admin123!"),
                Role = "Admin",
                IsActive = true
            },
            new UserEntity
            {
                Username = "viewer",
                PasswordHash = JwtTokenService.HashPassword("Viewer123!"),
                Role = "Viewer",
                IsActive = true
            });
        await db.SaveChangesAsync();
    }
}

bool swaggerEnabled = app.Environment.IsDevelopment()
    || app.Configuration.GetValue("Swagger:Enabled", true);
if (swaggerEnabled)
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

bool forceHttpsRedirection = app.Configuration.GetValue("ForceHttpsRedirection", false);
string configuredUrls = builder.Configuration["urls"]
    ?? Environment.GetEnvironmentVariable("ASPNETCORE_URLS")
    ?? string.Empty;
if (forceHttpsRedirection && configuredUrls.Contains("https://", StringComparison.OrdinalIgnoreCase))
{
    app.UseHttpsRedirection();
}
app.UseRouting();
app.UseCors("DashboardCors");
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();

app.MapControllers();
app.MapHub<MonitoringHub>("/monitoringHub");

app.MapGet("/health", (AgentConnectionRegistry registry) => Results.Ok(new
{
    Status = "Running",
    Application = "Monitoring.Server",
    ConnectedAgents = registry.GetConnectedAgentIds().Count,
    TimestampUtc = DateTimeOffset.UtcNow,
    TimestampLocal = DateTimeOffset.Now
}));

app.Run();
