using System;
using System.Collections.Concurrent;
using System.Collections.Generic;

namespace Monitoring.Server.Services;

public sealed class TcpIpSecurityTracker
{
    private readonly int _maxFailuresPerWindow;
    private readonly TimeSpan _window;
    private readonly TimeSpan _blockDuration;
    private readonly Func<DateTimeOffset> _utcNow;

    private readonly ConcurrentDictionary<string, IpState> _states = new(StringComparer.Ordinal);

    public TcpIpSecurityTracker(
        int maxFailuresPerWindow = 5,
        TimeSpan? window = null,
        TimeSpan? blockDuration = null,
        Func<DateTimeOffset>? utcNow = null)
    {
        _maxFailuresPerWindow = Math.Max(1, maxFailuresPerWindow);
        _window = window ?? TimeSpan.FromMinutes(1);
        _blockDuration = blockDuration ?? TimeSpan.FromMinutes(3);
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
    }

    public bool IsBlocked(string remoteIp, out DateTimeOffset blockedUntilUtc)
    {
        blockedUntilUtc = default;
        if (string.IsNullOrWhiteSpace(remoteIp) || !_states.TryGetValue(remoteIp, out var state))
            return false;

        DateTimeOffset now = _utcNow();
        lock (state.SyncRoot)
        {
            if (state.BlockedUntilUtc.HasValue && state.BlockedUntilUtc.Value > now)
            {
                blockedUntilUtc = state.BlockedUntilUtc.Value;
                return true;
            }

            if (state.BlockedUntilUtc.HasValue && state.BlockedUntilUtc.Value <= now)
            {
                state.BlockedUntilUtc = null;
                state.FailureTimestamps.Clear();
            }

            return false;
        }
    }

    public bool RecordFailure(string remoteIp, out DateTimeOffset blockedUntilUtc)
    {
        blockedUntilUtc = default;
        if (string.IsNullOrWhiteSpace(remoteIp))
            return false;

        DateTimeOffset now = _utcNow();
        IpState state = _states.GetOrAdd(remoteIp, _ => new IpState());
        lock (state.SyncRoot)
        {
            if (state.BlockedUntilUtc.HasValue && state.BlockedUntilUtc.Value > now)
            {
                blockedUntilUtc = state.BlockedUntilUtc.Value;
                return false;
            }

            DateTimeOffset cutoff = now - _window;
            while (state.FailureTimestamps.Count > 0 && state.FailureTimestamps.Peek() < cutoff)
                state.FailureTimestamps.Dequeue();

            state.FailureTimestamps.Enqueue(now);

            if (state.FailureTimestamps.Count > _maxFailuresPerWindow)
            {
                state.BlockedUntilUtc = now + _blockDuration;
                state.FailureTimestamps.Clear();
                blockedUntilUtc = state.BlockedUntilUtc.Value;
                return true;
            }

            return false;
        }
    }

    public void RecordSuccess(string remoteIp)
    {
        if (string.IsNullOrWhiteSpace(remoteIp))
            return;

        if (_states.TryGetValue(remoteIp, out var state))
        {
            lock (state.SyncRoot)
            {
                state.FailureTimestamps.Clear();
                state.BlockedUntilUtc = null;
            }
        }
    }

    private sealed class IpState
    {
        public object SyncRoot { get; } = new();
        public Queue<DateTimeOffset> FailureTimestamps { get; } = new();
        public DateTimeOffset? BlockedUntilUtc { get; set; }
    }
}
