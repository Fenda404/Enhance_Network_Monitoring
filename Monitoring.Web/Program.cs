using System.Net.WebSockets;

static string ResolveContentRoot()
{
    var candidates = new[]
    {
        Directory.GetCurrentDirectory(),
        AppContext.BaseDirectory,
        Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", ".."))
    };
    foreach (var dir in candidates)
    {
        if (Directory.Exists(Path.Combine(dir, "wwwroot")))
            return dir;
    }
    return Directory.GetCurrentDirectory();
}

var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    Args = args,
    ContentRootPath = ResolveContentRoot()
});

string NormalizeBaseUrl(string? raw, string fallback)
{
    if (!string.IsNullOrWhiteSpace(raw) &&
        Uri.TryCreate(raw.Trim(), UriKind.Absolute, out var parsed) &&
        (parsed.Scheme == Uri.UriSchemeHttp || parsed.Scheme == Uri.UriSchemeHttps))
    {
        return parsed.GetLeftPart(UriPartial.Authority).TrimEnd('/');
    }
    return fallback.TrimEnd('/');
}

var defaultServerUrl = NormalizeBaseUrl(
    Environment.GetEnvironmentVariable("MONITORING_SERVER_URL")
    ?? builder.Configuration["WebHost:DefaultServerUrl"],
    "https://localhost:7029");

var fallbackServerUrl = NormalizeBaseUrl(
    Environment.GetEnvironmentVariable("MONITORING_SERVER_FALLBACK_URL")
    ?? builder.Configuration["WebHost:FallbackServerUrl"],
    "http://127.0.0.1:5224");

bool allowInsecureTls = builder.Configuration.GetValue("WebHost:AllowInsecureBackendTls", true);

builder.Services.AddHttpClient("BackendRelay", client =>
{
    client.Timeout = TimeSpan.FromSeconds(15);
}).ConfigurePrimaryHttpMessageHandler(() =>
{
    var handler = new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        ConnectTimeout = TimeSpan.FromSeconds(2.5)
    };
    if (allowInsecureTls)
    {
        handler.SslOptions.RemoteCertificateValidationCallback = (_, _, _, _) => true;
    }
    return handler;
});

var app = builder.Build();

app.UseWebSockets();
app.UseDefaultFiles();
app.UseStaticFiles();

string ResolveTargetBase(HttpRequest req)
{
    string? overrideHeader = req.Headers["X-Monitoring-Server"].FirstOrDefault()
        ?? req.Query["targetServer"].FirstOrDefault();
    return NormalizeBaseUrl(overrideHeader, defaultServerUrl);
}

List<string> BuildCandidateBases(HttpRequest req)
{
    string primary = ResolveTargetBase(req);
    var list = new List<string> { primary };

    if (Uri.TryCreate(primary, UriKind.Absolute, out var u))
    {
        if (u.Scheme == Uri.UriSchemeHttps && u.Port == 7029)
            list.Add($"http://{u.Host}:5224");
        else if (u.Scheme == Uri.UriSchemeHttp && u.Port == 5224)
            list.Add($"https://{u.Host}:7029");

        // Also auto-fallback between http and https on the same custom port (e.g. :5000 or :7029)
        string altScheme = u.Scheme == Uri.UriSchemeHttps ? Uri.UriSchemeHttp : Uri.UriSchemeHttps;
        string altSamePort = $"{altScheme}://{u.Authority}";
        if (!list.Contains(altSamePort, StringComparer.OrdinalIgnoreCase))
            list.Add(altSamePort);
    }

    if (!list.Contains(fallbackServerUrl, StringComparer.OrdinalIgnoreCase) &&
        string.Equals(primary, defaultServerUrl, StringComparison.OrdinalIgnoreCase))
    {
        list.Add(fallbackServerUrl);
    }

    return list;
}

var hopByHopHeaders = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
{
    "Connection",
    "Keep-Alive",
    "Proxy-Authenticate",
    "Proxy-Authorization",
    "TE",
    "Trailer",
    "Transfer-Encoding",
    "Upgrade",
    "Host"
};

app.MapGet("/web-config.json", () => Results.Ok(new
{
    defaultServerUrl,
    fallbackServerUrl,
    relayAvailable = true,
    application = "Monitoring.Web",
    mode = "host-any"
}));

async Task ForwardHttpAsync(HttpContext ctx, string targetPath, IHttpClientFactory httpFactory)
{
    string query = ctx.Request.QueryString.HasValue ? ctx.Request.QueryString.Value! : string.Empty;
    byte[]? bodyBytes = null;
    if (ctx.Request.ContentLength > 0 ||
        ctx.Request.Headers.ContainsKey("Transfer-Encoding") ||
        string.Equals(ctx.Request.Method, "POST", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(ctx.Request.Method, "PUT", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(ctx.Request.Method, "PATCH", StringComparison.OrdinalIgnoreCase))
    {
        using var ms = new MemoryStream();
        await ctx.Request.Body.CopyToAsync(ms, ctx.RequestAborted);
        bodyBytes = ms.ToArray();
    }

    var candidates = BuildCandidateBases(ctx.Request);
    var client = httpFactory.CreateClient("BackendRelay");
    Exception? lastErr = null;
    string? lastTarget = null;

    foreach (string baseUrl in candidates)
    {
        string targetUri = $"{baseUrl}{targetPath}{query}";
        lastTarget = targetUri;

        using var reqMsg = new HttpRequestMessage(new HttpMethod(ctx.Request.Method), targetUri);

        foreach (var h in ctx.Request.Headers)
        {
            if (hopByHopHeaders.Contains(h.Key) ||
                string.Equals(h.Key, "X-Monitoring-Server", StringComparison.OrdinalIgnoreCase) ||
                h.Key.StartsWith("Content-", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            reqMsg.Headers.TryAddWithoutValidation(h.Key, h.Value.ToArray());
        }

        if (bodyBytes != null)
        {
            reqMsg.Content = new ByteArrayContent(bodyBytes);
            if (!string.IsNullOrWhiteSpace(ctx.Request.ContentType))
                reqMsg.Content.Headers.TryAddWithoutValidation("Content-Type", ctx.Request.ContentType);
        }

        try
        {
            using var respMsg = await client.SendAsync(reqMsg, HttpCompletionOption.ResponseHeadersRead, ctx.RequestAborted);
            ctx.Response.StatusCode = (int)respMsg.StatusCode;

            foreach (var h in respMsg.Headers)
            {
                if (!hopByHopHeaders.Contains(h.Key))
                    ctx.Response.Headers[h.Key] = h.Value.ToArray();
            }
            foreach (var h in respMsg.Content.Headers)
            {
                if (!hopByHopHeaders.Contains(h.Key))
                    ctx.Response.Headers[h.Key] = h.Value.ToArray();
            }

            await respMsg.Content.CopyToAsync(ctx.Response.Body, ctx.RequestAborted);
            return;
        }
        catch (OperationCanceledException) when (ctx.RequestAborted.IsCancellationRequested)
        {
            return;
        }
        catch (Exception ex) when (ex is HttpRequestException || ex is TaskCanceledException)
        {
            lastErr = ex;
        }
    }

    ctx.Response.StatusCode = StatusCodes.Status502BadGateway;
    await ctx.Response.WriteAsJsonAsync(new
    {
        error = "UPSTREAM_UNREACHABLE",
        targetUri = lastTarget,
        message = $"Cannot reach Monitoring.Server at {lastTarget}: {lastErr?.Message}"
    });
}

async Task ForwardHubAsync(HttpContext ctx, string? rest, IHttpClientFactory httpFactory)
{
    string suffix = string.IsNullOrEmpty(rest) ? "" : $"/{rest}";
    if (!ctx.WebSockets.IsWebSocketRequest)
    {
        await ForwardHttpAsync(ctx, $"/monitoringHub{suffix}", httpFactory);
        return;
    }

    var candidates = BuildCandidateBases(ctx.Request);
    ClientWebSocket? upstream = null;
    Exception? lastErr = null;
    string? lastWsUri = null;

    foreach (string baseUrl in candidates)
    {
        var httpUri = new Uri($"{baseUrl}/monitoringHub{suffix}{ctx.Request.QueryString}");
        var wsUri = new UriBuilder(httpUri)
        {
            Scheme = httpUri.Scheme == Uri.UriSchemeHttps ? "wss" : "ws"
        }.Uri;
        lastWsUri = wsUri.ToString();

        var candidateWs = new ClientWebSocket();
        if (allowInsecureTls)
        {
            candidateWs.Options.RemoteCertificateValidationCallback = (_, _, _, _) => true;
        }
        if (ctx.Request.Headers.TryGetValue("Authorization", out var auth))
            candidateWs.Options.SetRequestHeader("Authorization", auth.ToString());
        foreach (string subProto in ctx.WebSockets.WebSocketRequestedProtocols)
            candidateWs.Options.AddSubProtocol(subProto);

        try
        {
            await candidateWs.ConnectAsync(wsUri, ctx.RequestAborted);
            upstream = candidateWs;
            break;
        }
        catch (Exception ex)
        {
            lastErr = ex;
            candidateWs.Dispose();
        }
    }

    if (upstream is null)
    {
        ctx.Response.StatusCode = StatusCodes.Status502BadGateway;
        await ctx.Response.WriteAsJsonAsync(new
        {
            error = "UPSTREAM_WS_UNREACHABLE",
            targetUri = lastWsUri,
            message = $"Cannot connect WebSocket to Monitoring.Server ({lastWsUri}): {lastErr?.Message}"
        });
        return;
    }

    using (upstream)
    {
        using var downstream = await ctx.WebSockets.AcceptWebSocketAsync(upstream.SubProtocol);

        static async Task PumpAsync(WebSocket src, WebSocket dst, CancellationToken ct)
        {
            var buf = new byte[16 * 1024];
            try
            {
                while (src.State == WebSocketState.Open && dst.State == WebSocketState.Open && !ct.IsCancellationRequested)
                {
                    var res = await src.ReceiveAsync(buf, ct);
                    if (res.MessageType == WebSocketMessageType.Close)
                    {
                        if (dst.State == WebSocketState.Open || dst.State == WebSocketState.CloseReceived)
                            await dst.CloseOutputAsync(res.CloseStatus ?? WebSocketCloseStatus.NormalClosure, res.CloseStatusDescription, CancellationToken.None);
                        break;
                    }
                    await dst.SendAsync(buf.AsMemory(0, res.Count), res.MessageType, res.EndOfMessage, ct);
                }
            }
            catch (OperationCanceledException) { }
            catch (WebSocketException) { }
        }

        await Task.WhenAny(
            PumpAsync(downstream, upstream, ctx.RequestAborted),
            PumpAsync(upstream, downstream, ctx.RequestAborted));
    }
}

app.Map("/relay/api/{**rest}", async (HttpContext ctx, string? rest, IHttpClientFactory httpFactory) =>
    await ForwardHttpAsync(ctx, $"/api/{rest}", httpFactory));

app.Map("/api/{**rest}", async (HttpContext ctx, string? rest, IHttpClientFactory httpFactory) =>
    await ForwardHttpAsync(ctx, $"/api/{rest}", httpFactory));

app.MapGet("/relay/health", async (HttpContext ctx, IHttpClientFactory httpFactory) =>
    await ForwardHttpAsync(ctx, "/health", httpFactory));

app.Map("/relay/swagger/{**rest}", async (HttpContext ctx, string? rest, IHttpClientFactory httpFactory) =>
    await ForwardHttpAsync(ctx, string.IsNullOrEmpty(rest) ? "/swagger" : $"/swagger/{rest}", httpFactory));

app.Map("/swagger/{**rest}", async (HttpContext ctx, string? rest, IHttpClientFactory httpFactory) =>
    await ForwardHttpAsync(ctx, string.IsNullOrEmpty(rest) ? "/swagger" : $"/swagger/{rest}", httpFactory));

app.Map("/relay/monitoringHub/{**rest}", async (HttpContext ctx, string? rest, IHttpClientFactory httpFactory) =>
    await ForwardHubAsync(ctx, rest, httpFactory));

app.Map("/monitoringHub/{**rest}", async (HttpContext ctx, string? rest, IHttpClientFactory httpFactory) =>
    await ForwardHubAsync(ctx, rest, httpFactory));

app.MapFallbackToFile("index.html");

app.Run();
