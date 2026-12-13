
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Authorization;
using Microsoft.EntityFrameworkCore;

using Monitoring.Server.Data;
using Monitoring.Server.Entities;
using Monitoring.Shared.DTOs;

namespace Monitoring.Server.Controllers;

[ApiController]
[Authorize]
[Route("api/[controller]")]
public sealed class MetricsController : ControllerBase
{
    private readonly MonitoringDbContext _dbContext;
    private readonly ILogger<MetricsController> _logger;

    public MetricsController(
        MonitoringDbContext dbContext,
        ILogger<MetricsController> logger)
    {
        _dbContext = dbContext;
        _logger = logger;
    }

    // =====================================================
    // GET METRIC HISTORY
    // GET: api/metrics/{agentId}
    // =====================================================

    [HttpGet("{agentId}")]
    [ProducesResponseType(
        typeof(PagedResultDto<MetricHistoryDto>),
        StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<ActionResult<PagedResultDto<MetricHistoryDto>>>
        GetMetricHistory(
            string agentId,
            [FromQuery] DateTimeOffset? fromUtc = null,
            [FromQuery] DateTimeOffset? toUtc = null,
            [FromQuery] int page = 1,
            [FromQuery] int pageSize = 100,
            CancellationToken cancellationToken = default)
    {
        // ================================================
        // 1. VALIDATE AGENT ID
        // ================================================

        if (string.IsNullOrWhiteSpace(agentId))
        {
            return BadRequest(new
            {
                Message = "AgentId cannot be empty."
            });
        }

        // Chuẩn hóa AgentId trước khi truy vấn.
        agentId = agentId.Trim();

        // ================================================
        // 2. VALIDATE PAGINATION
        // ================================================

        if (page < 1)
        {
            return BadRequest(new
            {
                Message = "Page must be greater than zero."
            });
        }

        if (pageSize < 1 || pageSize > 500)
        {
            return BadRequest(new
            {
                Message = "PageSize must be between 1 and 500."
            });
        }

        if (fromUtc.HasValue &&
            toUtc.HasValue &&
            fromUtc.Value > toUtc.Value)
        {
            return BadRequest(new
            {
                Message = "FromUtc cannot be greater than ToUtc."
            });
        }

        long skipLong = ((long)page - 1) * pageSize;

        if (skipLong > int.MaxValue)
        {
            return BadRequest(new
            {
                Message = "Requested page is too large."
            });
        }

        int skip = (int)skipLong;

        // ================================================
        // 3. CHECK AGENT EXISTS
        // ================================================

        bool agentExists = await _dbContext.Agents
            .AsNoTracking()
            .AnyAsync(
                a => a.AgentId == agentId,
                cancellationToken);

        if (!agentExists)
        {
            _logger.LogWarning(
                "Cannot retrieve metrics. Agent {AgentId} was not found.",
                agentId);

            return NotFound(new
            {
                Message = $"Agent '{agentId}' was not found."
            });
        }

        // ================================================
        // 4. BUILD METRIC QUERY
        // ================================================

        IQueryable<MetricEntity> query =
            _dbContext.Metrics
                .AsNoTracking()
                .Where(m => m.AgentId == agentId);

        // Filter by starting timestamp.
        if (fromUtc.HasValue)
        {
            DateTimeOffset from =
                fromUtc.Value.ToUniversalTime();

            query = query.Where(
                m => m.Timestamp >= from);
        }

        // Filter by ending timestamp.
        if (toUtc.HasValue)
        {
            DateTimeOffset to =
                toUtc.Value.ToUniversalTime();

            query = query.Where(
                m => m.Timestamp <= to);
        }

        // ================================================
        // 5. COUNT RECORDS
        // ================================================

        int totalCount = await query.CountAsync(
            cancellationToken);

        // ================================================
        // 6. PAGINATION AND PROJECTION
        // ================================================

        // Lấy dữ liệu mới nhất trước.
        // Id được dùng làm tiêu chí phụ khi Timestamp trùng nhau.
        var items = await query
            .OrderByDescending(m => m.Timestamp)
            .ThenByDescending(m => m.Id)
            .Skip(skip)
            .Take(pageSize)
            .Select(m => new MetricHistoryDto
            {
                Id = m.Id,
                AgentId = m.AgentId,

                Timestamp = m.Timestamp,

                CpuUsage = m.CpuUsage,

                RamUsage = m.RamUsage,
                RamTotalBytes = m.RamTotalBytes,
                RamAvailableBytes = m.RamAvailableBytes,

                DiskPath = m.DiskPath,
                DiskUsage = m.DiskUsage,
                DiskTotalBytes = m.DiskTotalBytes,
                DiskUsedBytes = m.DiskUsedBytes,
                DiskFreeBytes = m.DiskFreeBytes,
                NetworkUploadBytesPerSecond = m.NetworkUploadBytesPerSecond,
                NetworkDownloadBytesPerSecond = m.NetworkDownloadBytesPerSecond,
                NetworkLatencyMs = m.NetworkLatencyMs,
                PacketLossPercent = m.PacketLossPercent
            })
            .ToListAsync(cancellationToken);

        // ================================================
        // 7. BUILD PAGED RESPONSE
        // ================================================

        var result = new PagedResultDto<MetricHistoryDto>
        {
            Items = items,
            Page = page,
            PageSize = pageSize,
            TotalCount = totalCount
        };

        _logger.LogInformation(
            "Retrieved metric history for Agent {AgentId}. " +
            "Page: {Page}, PageSize: {PageSize}, Total: {TotalCount}",
            agentId,
            page,
            pageSize,
            totalCount);

        return Ok(result);
    }
}
