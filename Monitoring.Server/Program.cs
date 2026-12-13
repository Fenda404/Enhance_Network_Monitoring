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

if (allowedOrigins.Length == 0)
{
    throw new InvalidOperationException(
        "No CORS origins have been configured.");
}

builder.Services.AddCors(options =>
{
    options.AddPolicy("DashboardCors", policy =>
    {
        policy
            .WithOrigins(allowedOrigins)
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
    await db.Database.MigrateAsync();

    if (app.Environment.IsDevelopment() && !await db.Users.AnyAsync())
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

if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

app.UseHttpsRedirection();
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
