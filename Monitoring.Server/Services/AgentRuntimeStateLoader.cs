
using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Monitoring.Server.Data;

namespace Monitoring.Server.Services
{
    public sealed class AgentRuntimeStateLoader : IHostedService
    {
        private readonly IServiceScopeFactory _scopeFactory;
        private readonly AgentStatusService _agentStatusService;
        private readonly ILogger<AgentRuntimeStateLoader> _logger;

        public AgentRuntimeStateLoader(
            IServiceScopeFactory scopeFactory,
            AgentStatusService agentStatusService,
            ILogger<AgentRuntimeStateLoader> logger)
        {
            _scopeFactory = scopeFactory;
            _agentStatusService = agentStatusService;
            _logger = logger;
        }

        // ==========================================
        // LOAD RUNTIME STATE WHEN SERVER STARTS
        // ==========================================

        public async Task StartAsync(
            CancellationToken cancellationToken)
        {
            await using var scope =
                _scopeFactory.CreateAsyncScope();

            var dbContext = scope.ServiceProvider
                .GetRequiredService<MonitoringDbContext>();

            // Lấy các Agent đang được đánh dấu Online
            var agents = await dbContext.Agents
                .AsNoTracking()
                .Where(x => x.IsOnline && x.LastSeen != null)
                .Select(x => new
                {
                    x.AgentId,
                    x.LastSeen,
                    x.CurrentSessionId
                })
                .ToListAsync(cancellationToken);

            if (agents.Count == 0)
            {
                _logger.LogInformation(
                    "No online Agents to restore.");

                return;
            }

            var agentIds = agents
                .Select(x => x.AgentId)
                .ToList();

            // Lấy lịch sử Session của các Agent.
            // Chỉ cần dùng Session hiện tại để khôi phục
            // LastSequence vào bộ nhớ.
            var sessions = await dbContext.AgentSessions
                .AsNoTracking()
                .Where(x => agentIds.Contains(x.AgentId))
                .ToListAsync(cancellationToken);

            var sessionLookup = sessions.ToDictionary(
                x => (x.AgentId, x.SessionId));

            int restoredCount = 0;

            foreach (var agent in agents)
            {
                DateTimeOffset lastSeen = agent.LastSeen!.Value;

                _agentStatusService.SeedLastSeenIfAbsent(
                    agent.AgentId,
                    lastSeen);

                if (!string.IsNullOrWhiteSpace(
                    agent.CurrentSessionId))
                {
                    if (sessionLookup.TryGetValue(
                        (agent.AgentId, agent.CurrentSessionId),
                        out var session))
                    {
                        _agentStatusService.SeedSessionIfAbsent(
                            agent.AgentId,
                            session.SessionId,
                            session.LastSequence,
                            lastSeen);
                    }
                    else
                    {
                        // Agent có CurrentSessionId nhưng
                        // không tìm được bản ghi Session.
                        // Không tự tạo Session giả trong RAM.
                        _agentStatusService.SeedLastSeenIfAbsent(
                            agent.AgentId,
                            lastSeen);

                        _logger.LogWarning(
                            "Current Session record not found for Agent {AgentId}.",
                            agent.AgentId);
                    }
                }

                restoredCount++;
            }

            _logger.LogInformation(
                "Restored runtime state for {Count} Agents.",
                restoredCount);
        }

        // ==========================================
        // STOP
        // ==========================================

        public Task StopAsync(
            CancellationToken cancellationToken)
        {
            return Task.CompletedTask;
        }
    }
}
