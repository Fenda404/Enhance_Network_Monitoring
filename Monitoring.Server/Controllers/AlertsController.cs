
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Authorization;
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
public sealed class AlertsController : ControllerBase
{
    private readonly MonitoringDbContext _dbContext;
    private readonly AlertService _alertService;
    private readonly ILogger<AlertsController> _logger;

    public AlertsController(
        MonitoringDbContext dbContext,
        AlertService alertService,
        ILogger<AlertsController> logger)
    {
        _dbContext = dbContext;
        _alertService = alertService;
        _logger = logger;
    }

    // =====================================================
    // GET ALL ALERTS
    // GET: api/alerts
    // =====================================================

    [HttpGet]
    [ProducesResponseType(
        typeof(PagedResultDto<AlertDto>),
        StatusCodes.Status200OK)]
    public async Task<ActionResult<PagedResultDto<AlertDto>>>
        GetAlerts(
            [FromQuery] string? agentId = null,
            [FromQuery] string? alertType = null,
            [FromQuery] string? severity = null,
            [FromQuery] string? resourceKey = null,
            [FromQuery] bool? isResolved = null,
            [FromQuery] DateTimeOffset? fromUtc = null,
            [FromQuery] DateTimeOffset? toUtc = null,
            [FromQuery] int page = 1,
            [FromQuery] int pageSize = 100,
            CancellationToken cancellationToken = default)
    {
        // ================================================
        // 1. VALIDATE PAGINATION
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

        // ================================================
        // 2. VALIDATE DATE RANGE
        // ================================================

        if (fromUtc.HasValue &&
            toUtc.HasValue &&
            fromUtc.Value > toUtc.Value)
        {
            return BadRequest(new
            {
                Message = "FromUtc cannot be greater than ToUtc."
            });
        }

        // ================================================
        // 3. NORMALIZE FILTER PARAMETERS
        // ================================================

        if (agentId != null)
        {
            if (string.IsNullOrWhiteSpace(agentId))
            {
                return BadRequest(new
                {
                    Message = "AgentId cannot be empty."
                });
            }

            agentId = agentId.Trim();
        }

        alertType = string.IsNullOrWhiteSpace(alertType)
            ? null
            : alertType.Trim().ToUpperInvariant();

        severity = string.IsNullOrWhiteSpace(severity)
            ? null
            : severity.Trim().ToUpperInvariant();

        resourceKey = string.IsNullOrWhiteSpace(resourceKey)
            ? null
            : resourceKey.Trim();

        // Prevent integer overflow during pagination.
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
        // 4. BUILD ALERT QUERY
        // ================================================

        IQueryable<AlertEntity> query = _dbContext.Alerts
            .AsNoTracking();

        if (agentId != null)
        {
            query = query.Where(
                a => a.AgentId == agentId);
        }

        if (alertType != null)
        {
            query = query.Where(
                a => a.AlertType == alertType);
        }

        if (severity != null)
        {
            query = query.Where(
                a => a.Severity == severity);
        }

        if (resourceKey != null)
        {
            query = query.Where(
                a => a.ResourceKey == resourceKey);
        }

        if (isResolved.HasValue)
        {
            query = query.Where(
                a => a.IsResolved == isResolved.Value);
        }

        if (fromUtc.HasValue)
        {
            DateTimeOffset from =
                fromUtc.Value.ToUniversalTime();

            query = query.Where(
                a => a.CreatedAt >= from);
        }

        if (toUtc.HasValue)
        {
            DateTimeOffset to =
                toUtc.Value.ToUniversalTime();

            query = query.Where(
                a => a.CreatedAt <= to);
        }

        // ================================================
        // 5. COUNT ALERTS
        // ================================================

        int totalCount = await query.CountAsync(
            cancellationToken);

        // ================================================
        // 6. PAGINATION AND DTO PROJECTION
        // ================================================

        var items = await query
            .OrderByDescending(a => a.CreatedAt)
            .ThenByDescending(a => a.Id)
            .Skip(skip)
            .Take(pageSize)
            .Select(a => new AlertDto
            {
                Id = a.Id,
                AgentId = a.AgentId,
                AlertType = a.AlertType,
                Severity = a.Severity,
                Message = a.Message,
                ResourceKey = a.ResourceKey,
                CreatedAt = a.CreatedAt,
                IsResolved = a.IsResolved,
                ResolvedAt = a.ResolvedAt
            })
            .ToListAsync(cancellationToken);

        // ================================================
        // 7. BUILD RESPONSE
        // ================================================

        var result = new PagedResultDto<AlertDto>
        {
            Items = items,
            Page = page,
            PageSize = pageSize,
            TotalCount = totalCount
        };

        _logger.LogInformation(
            "Retrieved alerts. Page: {Page}, " +
            "PageSize: {PageSize}, Total: {TotalCount}",
            page,
            pageSize,
            totalCount);

        return Ok(result);
    }

    // =====================================================
    // GET ALERT SUMMARY (ALL ACTIVE ALERTS, NOT JUST CURRENT PAGE)
    // GET: api/alerts/summary
    // =====================================================

    [HttpGet("summary")]
    public async Task<ActionResult<AlertSummaryDto>> GetSummary(
        CancellationToken cancellationToken = default)
    {
        var groups = await _dbContext.Alerts.AsNoTracking()
            .Where(a => !a.IsResolved)
            .GroupBy(a => a.Severity)
            .Select(g => new { Severity = g.Key, Count = g.Count() })
            .ToListAsync(cancellationToken);

        return Ok(new AlertSummaryDto
        {
            TotalActive = groups.Sum(x => x.Count),
            Critical = groups.Where(x => x.Severity == "CRITICAL").Sum(x => x.Count),
            Warning = groups.Where(x => x.Severity == "WARNING").Sum(x => x.Count),
            Info = groups.Where(x => x.Severity == "INFO").Sum(x => x.Count)
        });
    }

    // =====================================================
    // GET ALERT BY ID
    // GET: api/alerts/{id}
    // =====================================================

    [HttpGet("{id:long}")]
    [ProducesResponseType(
        typeof(AlertDto),
        StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<ActionResult<AlertDto>> GetAlertById(
        long id,
        CancellationToken cancellationToken = default)
    {
        if (id <= 0)
        {
            return BadRequest(new
            {
                Message = "Alert ID must be greater than zero."
            });
        }

        var alert = await _dbContext.Alerts
            .AsNoTracking()
            .Where(a => a.Id == id)
            .Select(a => new AlertDto
            {
                Id = a.Id,
                AgentId = a.AgentId,
                AlertType = a.AlertType,
                Severity = a.Severity,
                Message = a.Message,
                ResourceKey = a.ResourceKey,
                CreatedAt = a.CreatedAt,
                IsResolved = a.IsResolved,
                ResolvedAt = a.ResolvedAt
            })
            .FirstOrDefaultAsync(cancellationToken);

        if (alert == null)
        {
            _logger.LogWarning(
                "Alert {AlertId} was not found.",
                id);

            return NotFound(new
            {
                Message = $"Alert '{id}' was not found."
            });
        }

        return Ok(alert);
    }

    // =====================================================
    // RESOLVE ALERT BY ID
    // PUT: api/alerts/{id}/resolve
    // =====================================================

    [HttpPut("{id:long}/resolve")]
    [Authorize(Roles = "Admin")]
    [EnableRateLimiting("ControlPolicy")]
    [ProducesResponseType(
        typeof(AlertDto),
        StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<ActionResult<AlertDto>> ResolveAlert(
        long id,
        CancellationToken cancellationToken = default)
    {
        if (id <= 0)
        {
            return BadRequest(new
            {
                Message = "Alert ID must be greater than zero."
            });
        }

        var resolvedAlert = await _alertService.ResolveByIdAsync(
            id,
            cancellationToken);

        if (resolvedAlert == null)
        {
            return NotFound(new
            {
                Message = $"Alert '{id}' was not found."
            });
        }

        _logger.LogInformation(
            "Alert {AlertId} resolved through REST API.",
            id);

        return Ok(resolvedAlert);
    }
}
