using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

using Monitoring.Server.Data;
using Monitoring.Server.Entities;
using Monitoring.Server.Services;
using Monitoring.Shared.DTOs;

namespace Monitoring.Server.Controllers;

[ApiController]
[Authorize]
[Route("api/[controller]")]
public sealed class AgentsController : ControllerBase
{
    private static readonly HashSet<string> AllowedCommandTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "POLL_NOW",
        "SET_INTERVAL",
        "PING_AGENT",
        "ROTATE_SESSION"
    };

    private readonly MonitoringDbContext _dbContext;
    private readonly AgentConnectionRegistry _connectionRegistry;
    private readonly AgentKeyRegistryStore _keyRegistryStore;
    private readonly RsaHybridEnvelopeService _envelopeService;
    private readonly AgentStatusService _agentStatusService;
    private readonly MonitoringNotificationService _notificationService;
    private readonly AuditLogService _auditLogService;
    private readonly ILogger<AgentsController> _logger;

    public AgentsController(
        MonitoringDbContext dbContext,
        AgentConnectionRegistry connectionRegistry,
        AgentKeyRegistryStore keyRegistryStore,
        RsaHybridEnvelopeService envelopeService,
        AgentStatusService agentStatusService,
        MonitoringNotificationService notificationService,
        AuditLogService auditLogService,
        ILogger<AgentsController> logger)
    {
        _dbContext = dbContext;
        _connectionRegistry = connectionRegistry;
        _keyRegistryStore = keyRegistryStore;
        _envelopeService = envelopeService;
        _agentStatusService = agentStatusService;
        _notificationService = notificationService;
        _auditLogService = auditLogService;
        _logger = logger;
    }

    [HttpGet]
    [ProducesResponseType(typeof(List<AgentStatusDto>), StatusCodes.Status200OK)]
    public async Task<ActionResult<List<AgentStatusDto>>> GetAgents(
        [FromQuery] bool onlineOnly = false,
        CancellationToken cancellationToken = default)
    {
        IQueryable<AgentEntity> query = _dbContext.Agents.AsNoTracking();

        if (onlineOnly)
        {
            query = query.Where(a => a.IsOnline);
        }

        var agents = await query
            .Include(a => a.Disks)
            .Include(a => a.Services)
            .AsSplitQuery()
            .OrderBy(a => a.AgentId)
            .ToListAsync(cancellationToken);

        var result = agents.Select(MapToDto).ToList();

        _logger.LogInformation(
            "Retrieved {Count} Agent(s). OnlineOnly: {OnlineOnly}",
            result.Count, onlineOnly);

        return Ok(result);
    }

    [HttpGet("{agentId}")]
    [ProducesResponseType(typeof(AgentStatusDto), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<ActionResult<AgentStatusDto>> GetAgentById(
        string agentId,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(agentId))
        {
            return BadRequest(new { Message = "AgentId cannot be empty." });
        }

        agentId = agentId.Trim();

        var agent = await _dbContext.Agents
            .AsNoTracking()
            .Include(a => a.Disks)
            .Include(a => a.Services)
            .AsSplitQuery()
            .FirstOrDefaultAsync(a => a.AgentId == agentId, cancellationToken);

        if (agent == null)
        {
            return NotFound(new { Message = $"Agent '{agentId}' was not found." });
        }

        return Ok(MapToDto(agent));
    }

    [HttpPost("{agentId}/commands")]
    [Authorize(Roles = "Admin")]
    [EnableRateLimiting("ControlPolicy")]
    [ProducesResponseType(typeof(AgentCommandAckDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(AgentCommandAckDto), StatusCodes.Status202Accepted)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status409Conflict)]
    public async Task<ActionResult<AgentCommandAckDto>> SendCommand(
        string agentId,
        [FromBody] SendAgentCommandRequestDto request,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(agentId))
            return BadRequest(new { Message = "AgentId cannot be empty." });

        agentId = agentId.Trim();

        string commandType = (request?.CommandType ?? string.Empty).Trim().ToUpperInvariant();
        if (!AllowedCommandTypes.Contains(commandType))
        {
            return BadRequest(new
            {
                Message = $"Unsupported CommandType '{commandType}'. Allowed: {string.Join(", ", AllowedCommandTypes)}."
            });
        }

        var sanitizedParams = new Dictionary<string, string>(StringComparer.Ordinal);
        if (request?.Parameters != null)
        {
            foreach (var kv in request.Parameters)
            {
                if (!string.IsNullOrWhiteSpace(kv.Key) && kv.Key.Length <= 50 && kv.Value != null && kv.Value.Length <= 200)
                {
                    sanitizedParams[kv.Key.Trim()] = kv.Value.Trim();
                }
            }
        }

        if (commandType == "SET_INTERVAL")
        {
            if (!sanitizedParams.TryGetValue("intervalSeconds", out string? rawInterval) ||
                !double.TryParse(rawInterval, NumberStyles.Float, CultureInfo.InvariantCulture, out double seconds) ||
                !double.IsFinite(seconds) || seconds < 2 || seconds > 60)
            {
                return BadRequest(new { Message = "SET_INTERVAL requires parameter 'intervalSeconds' between 2 and 60." });
            }

            sanitizedParams["intervalSeconds"] = seconds.ToString(CultureInfo.InvariantCulture);
        }

        if (!_connectionRegistry.IsConnected(agentId))
        {
            return Conflict(new
            {
                Message = $"Agent '{agentId}' is not currently connected via TCP."
            });
        }

        var command = new AgentCommandDto
        {
            CommandId = Guid.NewGuid().ToString(),
            AgentId = agentId,
            CommandType = commandType,
            Parameters = sanitizedParams,
            IssuedAtUtc = DateTimeOffset.UtcNow,
            IssuedBy = User?.Identity?.Name ?? "dashboard"
        };

        await _auditLogService.RecordAsync(
            actor: command.IssuedBy,
            action: "AgentCommandSent",
            entityType: "AgentCommand",
            entityId: command.CommandId,
            details: $"Target={agentId}, Type={commandType}, Params={JsonSerializer.Serialize(sanitizedParams)}",
            cancellationToken: cancellationToken);

        CommandDispatchResult dispatch = await _connectionRegistry.SendEncryptedCommandAsync(
            command,
            ackTimeout: TimeSpan.FromSeconds(8),
            cancellationToken: cancellationToken);

        if (!dispatch.Connected)
        {
            return Conflict(new { Message = dispatch.ErrorMessage ?? "Agent disconnected before delivery." });
        }

        if (dispatch.AckReceived && dispatch.Ack != null)
        {
            return Ok(dispatch.Ack);
        }

        return Accepted(dispatch.Ack);
    }

    [HttpDelete("{agentId}/key")]
    [Authorize(Roles = "Admin")]
    [EnableRateLimiting("ControlPolicy")]
    [ProducesResponseType(typeof(RevokeAgentKeyResultDto), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<ActionResult<RevokeAgentKeyResultDto>> RevokeAgentKey(
        string agentId,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(agentId))
            return BadRequest(new { Message = "AgentId cannot be empty." });

        agentId = agentId.Trim();

        KeyRevocationResult result = _keyRegistryStore.RevokeAgentKey(agentId);
        bool existsInDb = await _dbContext.Agents
            .AsNoTracking()
            .AnyAsync(a => a.AgentId == agentId, cancellationToken);

        if (!result.Found && !existsInDb)
            return NotFound(new { result.Message });

        _envelopeService.EvictKeyFromCache(result.DeletedPublicKeyFullPath);
        bool disconnected = _connectionRegistry.DisconnectAgent(agentId);

        string message = result.Found
            ? result.Message
            : $"No active RSA key was registered for Agent '{agentId}' (already revoked or legacy record).";

        await _auditLogService.RecordAsync(
            actor: User?.Identity?.Name ?? "dashboard",
            action: "AgentKeyRevoked",
            entityType: "AgentKey",
            entityId: agentId,
            details: $"Found={result.Found}, Dynamic={result.RemovedFromDynamicRegistry}, Static={result.RemovedFromStaticRegistry}, Disconnected={disconnected}",
            cancellationToken: cancellationToken);

        return Ok(new RevokeAgentKeyResultDto
        {
            AgentId = agentId,
            Revoked = true,
            DisconnectedActiveSession = disconnected,
            RemovedFromDynamicRegistry = result.RemovedFromDynamicRegistry,
            RemovedFromStaticRegistry = result.RemovedFromStaticRegistry,
            Message = message
        });
    }

    // =====================================================
    // DELETE AGENT & HISTORICAL TELEMETRY FROM DATABASE
    // DELETE: api/agents/{agentId}
    // =====================================================

    [HttpDelete("{agentId}")]
    [Authorize(Roles = "Admin")]
    [EnableRateLimiting("ControlPolicy")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> DeleteAgent(
        string agentId,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(agentId))
            return BadRequest(new { Message = "AgentId cannot be empty." });

        agentId = agentId.Trim();

        var agent = await _dbContext.Agents
            .FirstOrDefaultAsync(a => a.AgentId == agentId, cancellationToken);

        KeyRevocationResult keyResult = _keyRegistryStore.RevokeAgentKey(agentId);
        _envelopeService.EvictKeyFromCache(keyResult.DeletedPublicKeyFullPath);
        bool disconnected = _connectionRegistry.DisconnectAgent(agentId);

        if (agent == null && !keyResult.Found)
            return NotFound(new { Message = $"Agent '{agentId}' was not found." });

        // Xóa các cảnh báo gắn với Agent (do quan hệ Alert -> Agent dùng DeleteBehavior.SetNull)
        await _dbContext.Alerts
            .Where(a => a.AgentId == agentId)
            .ExecuteDeleteAsync(cancellationToken);

        if (agent != null)
        {
            _dbContext.Agents.Remove(agent);
            await _dbContext.SaveChangesAsync(cancellationToken);
        }

        _agentStatusService.RemoveAgentState(agentId);
        await _notificationService.PublishAgentDeletedAsync(agentId, cancellationToken);

        await _auditLogService.RecordAsync(
            actor: User?.Identity?.Name ?? "dashboard",
            action: "AgentDeleted",
            entityType: "Agent",
            entityId: agentId,
            details: $"Deleted Agent '{agentId}' from database (KeyRevoked={keyResult.Found}, Disconnected={disconnected}).",
            cancellationToken: cancellationToken);

        return Ok(new
        {
            AgentId = agentId,
            Deleted = true,
            Message = $"Deleted Agent '{agentId}' and its telemetry/alerts from the system."
        });
    }

    private static AgentStatusDto MapToDto(AgentEntity agent)
    {
        return new AgentStatusDto
        {
            AgentId = agent.AgentId,
            Hostname = agent.Hostname,
            IpAddress = agent.IpAddress,
            OperatingSystem = agent.OperatingSystem,
            OsVersion = agent.OsVersion,
            LastCpuUsage = agent.LastCpuUsage,
            LastRamUsage = agent.LastRamUsage,
            LastRamTotalBytes = agent.LastRamTotalBytes,
            LastRamAvailableBytes = agent.LastRamAvailableBytes,
            LastDiskUsage = agent.LastDiskUsage,
            NetworkUploadBytesPerSecond = agent.NetworkUploadBytesPerSecond,
            NetworkDownloadBytesPerSecond = agent.NetworkDownloadBytesPerSecond,
            NetworkLatencyMs = agent.NetworkLatencyMs,
            PacketLossPercent = agent.PacketLossPercent,
            TopProcesses = SafeDeserialize<List<ProcessMetricDto>>(agent.LastTopProcessesJson),
            NetworkInterfaces = SafeDeserialize<List<NetworkInterfaceMetricDto>>(agent.LastNetworkInterfacesJson),
            IsOnline = agent.IsOnline,
            LastSeen = agent.LastSeen,
            Disks = agent.Disks
                .Select(d => new DiskMetricDto
                {
                    Path = d.Path,
                    Device = d.Device,
                    TotalBytes = d.TotalBytes,
                    UsedBytes = d.UsedBytes,
                    FreeBytes = d.FreeBytes,
                    UsagePercent = d.UsagePercent
                })
                .ToList(),
            Services = agent.Services
                .Select(s => new ServiceMetricDto
                {
                    Name = s.Name,
                    Host = s.Host,
                    Port = s.Port,
                    Status = s.Status,
                    ResponseTimeMs = s.ResponseTimeMs
                })
                .ToList()
        };
    }

    private static T SafeDeserialize<T>(string? json) where T : new()
    {
        try
        {
            return string.IsNullOrWhiteSpace(json)
                ? new T()
                : JsonSerializer.Deserialize<T>(json) ?? new T();
        }
        catch (JsonException)
        {
            return new T();
        }
    }
}
