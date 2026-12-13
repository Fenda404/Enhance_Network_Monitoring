
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Monitoring.Shared.DTOs;

namespace Monitoring.Server.Services
{
    public sealed class AgentStatusService
    {
        private const int MaxRememberedMessageIds = 256;
        private const int MaxRememberedSessions = 16;

        private readonly ConcurrentDictionary<string, AgentRuntimeState>
            _agents = new();

        // ==========================================
        // ACQUIRE AGENT PROCESSING LOCK
        // ==========================================

        public async ValueTask<IDisposable> AcquireProcessingLockAsync(
            string agentId,
            CancellationToken cancellationToken)
        {
            if (string.IsNullOrWhiteSpace(agentId))
            {
                throw new ArgumentException(
                    "AgentId cannot be empty.",
                    nameof(agentId));
            }

            var state = _agents.GetOrAdd(
                agentId,
                _ => new AgentRuntimeState());

            await state.ProcessingLock.WaitAsync(cancellationToken);

            return new ProcessingLease(state.ProcessingLock);
        }

        public void RemoveAgentState(string agentId)
        {
            if (string.IsNullOrWhiteSpace(agentId))
                return;

            _agents.TryRemove(agentId.Trim(), out _);
        }

        // ==========================================
        // VALIDATE MESSAGE METADATA AND REPLAY
        // ==========================================

        public bool TryValidateMessage(
            AgentMetricDto metric,
            string? currentSessionId,
            long persistedLastSequence,
            bool sessionAlreadyExists,
            out string rejectionReason)
        {
            rejectionReason = string.Empty;

            bool hasSession =
                !string.IsNullOrWhiteSpace(metric.SessionId);

            bool hasMessageId =
                !string.IsNullOrWhiteSpace(metric.MessageId);

            bool hasSequence = metric.Sequence > 0;

            bool hasAnyMetadata =
                hasSession ||
                hasMessageId ||
                metric.Sequence != 0;

            // Agent cũ chưa gửi thông tin Session.
            if (!hasAnyMetadata)
            {
                return true;
            }

            // Nếu sử dụng giao thức mở rộng,
            // bắt buộc phải có đủ ba trường.
            if (!hasSession || !hasMessageId || !hasSequence)
            {
                rejectionReason =
                    "SessionId, Sequence and MessageId must be provided together.";

                return false;
            }

            var state = _agents.GetOrAdd(
                metric.AgentId,
                _ => new AgentRuntimeState());

            lock (state.SyncRoot)
            {
                // Session đã từng được lưu trong DB
                // nhưng không còn là Session hiện tại.
                if (sessionAlreadyExists &&
                    !string.Equals(
                        metric.SessionId,
                        currentSessionId,
                        StringComparison.Ordinal))
                {
                    rejectionReason =
                        "Cannot reuse a previous SessionId.";

                    return false;
                }

                // Agent có CurrentSessionId nhưng thiếu
                // bản ghi Session tương ứng trong DB.
                if (!sessionAlreadyExists &&
                    string.Equals(
                        metric.SessionId,
                        currentSessionId,
                        StringComparison.Ordinal))
                {
                    rejectionReason =
                        "Current Session record is missing.";

                    return false;
                }

                // Kiểm tra lịch sử Session trong RAM.
                if (state.PreviousSessionIds.Contains(
                    metric.SessionId))
                {
                    rejectionReason =
                        "Cannot reuse a previous SessionId.";

                    return false;
                }

                bool isCurrentSession =
                    string.Equals(
                        metric.SessionId,
                        currentSessionId,
                        StringComparison.Ordinal);

                if (isCurrentSession)
                {
                    long highestSequence = Math.Max(
                        state.LastSequence,
                        persistedLastSequence);

                    if (metric.Sequence <= highestSequence)
                    {
                        rejectionReason =
                            "Duplicate or outdated Sequence detected.";

                        return false;
                    }
                }

                // Kiểm tra MessageId trùng trong Session hiện tại.
                if (string.Equals(
                        state.SessionId,
                        metric.SessionId,
                        StringComparison.Ordinal) &&
                    state.MessageIds.Contains(metric.MessageId))
                {
                    rejectionReason =
                        "Duplicate MessageId detected.";

                    return false;
                }
            }

            return true;
        }

        // ==========================================
        // MARK ACCEPTED MESSAGE
        // ==========================================

        public void MarkAccepted(
            AgentMetricDto metric,
            DateTimeOffset receivedAt)
        {
            var state = _agents.GetOrAdd(
                metric.AgentId,
                _ => new AgentRuntimeState());

            bool hasExtendedMetadata =
                !string.IsNullOrWhiteSpace(metric.SessionId) &&
                !string.IsNullOrWhiteSpace(metric.MessageId) &&
                metric.Sequence > 0;

            lock (state.SyncRoot)
            {
                if (hasExtendedMetadata)
                {
                    // Session thay đổi
                    if (!string.Equals(
                        state.SessionId,
                        metric.SessionId,
                        StringComparison.Ordinal))
                    {
                        // Ghi nhớ Session cũ
                        if (!string.IsNullOrWhiteSpace(state.SessionId))
                        {
                            RememberPreviousSession(
                                state,
                                state.SessionId);
                        }

                        state.SessionId = metric.SessionId;
                        state.LastSequence = 0;

                        state.MessageIds.Clear();
                        state.MessageIdQueue.Clear();
                    }

                    state.LastSequence = metric.Sequence;

                    // Ghi nhớ MessageId
                    if (state.MessageIds.Add(metric.MessageId))
                    {
                        state.MessageIdQueue.Enqueue(
                            metric.MessageId);
                    }

                    // Giới hạn MessageId trong RAM
                    while (state.MessageIdQueue.Count >
                           MaxRememberedMessageIds)
                    {
                        string oldMessageId =
                            state.MessageIdQueue.Dequeue();

                        state.MessageIds.Remove(oldMessageId);
                    }
                }

                state.LastSeen = receivedAt.ToUniversalTime();
            }
        }

        // ==========================================
        // UPDATE LAST SEEN (HEARTBEAT)
        // ==========================================

        public void UpdateLastSeen(
            string agentId,
            DateTimeOffset receivedAt)
        {
            if (string.IsNullOrWhiteSpace(agentId))
                return;

            var state = _agents.GetOrAdd(
                agentId,
                _ => new AgentRuntimeState());

            lock (state.SyncRoot)
            {
                state.LastSeen = receivedAt.ToUniversalTime();
            }
        }

        // ==========================================
        // REMEMBER PREVIOUS SESSION
        // ==========================================

        private static void RememberPreviousSession(
            AgentRuntimeState state,
            string sessionId)
        {
            if (!state.PreviousSessionIds.Add(sessionId))
            {
                return;
            }

            state.PreviousSessionQueue.Enqueue(sessionId);

            // Bộ nhớ RAM chỉ giữ tối đa 16 Session gần nhất.
            // Lịch sử đầy đủ vẫn được lưu trong PostgreSQL.
            while (state.PreviousSessionQueue.Count >
                   MaxRememberedSessions)
            {
                string oldSessionId =
                    state.PreviousSessionQueue.Dequeue();

                state.PreviousSessionIds.Remove(oldSessionId);
            }
        }

        // ==========================================
        // SEED LAST SEEN
        // ==========================================

        public void SeedLastSeenIfAbsent(
            string agentId,
            DateTimeOffset lastSeen)
        {
            if (string.IsNullOrWhiteSpace(agentId))
            {
                throw new ArgumentException(
                    "AgentId cannot be empty.",
                    nameof(agentId));
            }

            if (lastSeen == default)
            {
                return;
            }

            var state = _agents.GetOrAdd(
                agentId,
                _ => new AgentRuntimeState());

            lock (state.SyncRoot)
            {
                if (state.LastSeen == default)
                {
                    state.LastSeen = lastSeen.ToUniversalTime();
                }
            }
        }

        // ==========================================
        // SEED CURRENT SESSION
        // ==========================================

        public void SeedSessionIfAbsent(
            string agentId,
            string? sessionId,
            long lastSequence,
            DateTimeOffset lastSeen)
        {
            if (string.IsNullOrWhiteSpace(agentId))
            {
                throw new ArgumentException(
                    "AgentId cannot be empty.",
                    nameof(agentId));
            }

            var state = _agents.GetOrAdd(
                agentId,
                _ => new AgentRuntimeState());

            lock (state.SyncRoot)
            {
                if (string.IsNullOrWhiteSpace(state.SessionId) &&
                    !string.IsNullOrWhiteSpace(sessionId))
                {
                    state.SessionId = sessionId;
                    state.LastSequence = lastSequence;
                }

                if (state.LastSeen == default &&
                    lastSeen != default)
                {
                    state.LastSeen = lastSeen.ToUniversalTime();
                }
            }
        }

        // ==========================================
        // GET LAST SEEN
        // ==========================================

        public bool TryGetLastSeen(
            string agentId,
            out DateTimeOffset lastSeen)
        {
            lastSeen = default;

            if (!_agents.TryGetValue(agentId, out var state))
            {
                return false;
            }

            lock (state.SyncRoot)
            {
                if (state.LastSeen == default)
                {
                    return false;
                }

                lastSeen = state.LastSeen;
                return true;
            }
        }

        // ==========================================
        // GET TRACKED AGENTS
        // ==========================================

        public IReadOnlyList<string> GetTrackedAgentIds()
        {
            return _agents.Keys.ToArray();
        }

        // ==========================================
        // INTERNAL RUNTIME STATE
        // ==========================================

        private sealed class AgentRuntimeState
        {
            public readonly object SyncRoot = new();

            public readonly SemaphoreSlim ProcessingLock =
                new(1, 1);

            public string? SessionId { get; set; }

            public long LastSequence { get; set; }

            public DateTimeOffset LastSeen { get; set; }

            public HashSet<string> PreviousSessionIds { get; } =
                new(StringComparer.Ordinal);

            public Queue<string> PreviousSessionQueue { get; } =
                new();

            public HashSet<string> MessageIds { get; } =
                new(StringComparer.Ordinal);

            public Queue<string> MessageIdQueue { get; } =
                new();
        }

        // ==========================================
        // PROCESSING LOCK LEASE
        // ==========================================

        private sealed class ProcessingLease : IDisposable
        {
            private SemaphoreSlim? _semaphore;

            public ProcessingLease(SemaphoreSlim semaphore)
            {
                _semaphore = semaphore;
            }

            public void Dispose()
            {
                Interlocked.Exchange(
                    ref _semaphore,
                    null)?.Release();
            }
        }
    }
}
