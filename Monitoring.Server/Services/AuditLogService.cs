using Microsoft.EntityFrameworkCore;
using Monitoring.Server.Data;
using Monitoring.Server.Entities;

namespace Monitoring.Server.Services;

public sealed class AuditLogService
{
    private readonly MonitoringDbContext _db;
    public AuditLogService(MonitoringDbContext db) => _db = db;

    public async Task RecordAsync(string actor, string action, string entityType,
        string entityId, string details, CancellationToken cancellationToken = default)
    {
        _db.AuditLogs.Add(new AuditLogEntity
        {
            Actor = string.IsNullOrWhiteSpace(actor) ? "system" : actor[..Math.Min(actor.Length, 100)],
            Action = action[..Math.Min(action.Length, 100)],
            EntityType = entityType[..Math.Min(entityType.Length, 100)],
            EntityId = entityId[..Math.Min(entityId.Length, 150)],
            Details = details[..Math.Min(details.Length, 2000)],
            CreatedAt = DateTimeOffset.UtcNow
        });
        await _db.SaveChangesAsync(cancellationToken);
    }
}
