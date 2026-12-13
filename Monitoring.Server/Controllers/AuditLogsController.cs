using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Monitoring.Server.Data;

namespace Monitoring.Server.Controllers;

[ApiController]
[Authorize]
[Route("api/audit")]
public sealed class AuditLogsController : ControllerBase
{
    private readonly MonitoringDbContext _db;
    public AuditLogsController(MonitoringDbContext db) => _db = db;

    [HttpGet]
    public async Task<IActionResult> Get([FromQuery] int take = 100,
        CancellationToken cancellationToken = default)
    {
        take = Math.Clamp(take, 1, 500);
        var rows = await _db.AuditLogs.AsNoTracking()
            .OrderByDescending(x => x.CreatedAt)
            .Take(take)
            .Select(x => new
            {
                x.Id, x.Actor, x.Action, x.EntityType, x.EntityId, x.Details, x.CreatedAt
            })
            .ToListAsync(cancellationToken);
        return Ok(rows);
    }
}
