using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using Monitoring.Shared.DTOs;

namespace Monitoring.Server.Notifications;

public sealed class AlertWebhookQueue
{
    private readonly Channel<AlertDto> _channel = Channel.CreateBounded<AlertDto>(
        new BoundedChannelOptions(256)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
            SingleWriter = false
        });

    public bool Enqueue(AlertDto alert) => _channel.Writer.TryWrite(alert);

    public IAsyncEnumerable<AlertDto> ReadAllAsync(CancellationToken cancellationToken) =>
        _channel.Reader.ReadAllAsync(cancellationToken);
}
