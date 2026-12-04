using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace MarcoDrop.Protocol;

public enum TransferOrigin { Unknown, Local, RemoteOnBoundLink }

public sealed record CommittedFileRecord(
    string FileName,
    string FullPath,
    long Bytes,
    string Sha256,
    DateTimeOffset CommittedUtc);

public sealed record TransferTimings(
    string ArchiveEncoding,
    long WireBodyBytes,
    DateTimeOffset TlsConnectedUtc,
    DateTimeOffset? DiscoverRepliedUtc,
    DateTimeOffset AskHeadersUtc,
    DateTimeOffset AskParsedUtc,
    DateTimeOffset PromptShownUtc,
    DateTimeOffset PromptAcceptedUtc,
    DateTimeOffset AskReplyFlushedUtc,
    DateTimeOffset UploadHeadersUtc,
    DateTimeOffset? UploadFirstPayloadUtc,
    DateTimeOffset CommittedUtc,
    long AskToPromptMs,
    long UserConfirmMs,
    long DecisionToAskReplyFlushMs,
    long AskReplyToUploadHeadersMs,
    long UploadHeadersToCommitMs,
    long TotalAcceptToCommitMs);

public sealed record TransferCommitEvent(
    TransferOrigin Origin,
    string PeerAddress,
    string PeerFingerprint,
    string SenderName,
    IReadOnlyList<CommittedFileRecord> Files,
    TransferTimings? Timings = null);

public sealed record ReceiverOptions(string ReceiverName, string SaveDirectory)
{
    public IPAddress BindAddress { get; init; } = IPAddress.Loopback;
    public int Port { get; init; }
    public int? SecondaryPort { get; init; }
    public TransferFileAccess FileAccessContext { get; init; } = TransferFileAccess.CurrentProcess;
    public long MaxTransferBytes { get; init; } = 4L * 1024 * 1024 * 1024;
    public Action<TransferCommitEvent>? OnTransferCommitted { get; init; }
    public Action<bool>? OnTransportBusyChanged { get; init; }
    public Action? OnPeerDiscovered { get; init; }
    // Capture the link at TCP accept time. Invoke the returned callback only after this
    // socket completes TLS and we successfully reply to its AirDrop /Discover request.
    public Func<IPAddress, Action?>? CaptureRemoteDiscover { get; init; }
    internal TimeSpan UploadIdleTimeout { get; init; } = TimeSpan.FromMinutes(3);
}

public sealed record TransferOffer(string SenderName, IReadOnlyList<string> FileNames, string PeerFingerprint);

public sealed class ReceiverServer : IAsyncDisposable
{
    private static readonly byte[] MediaCapabilities = """{"Version":1}"""u8.ToArray();
    private readonly ReceiverOptions options;
    private readonly Func<TransferOffer, CancellationToken, Task<bool>> confirm;
    private readonly Action<string>? log;
    private readonly Action<IReadOnlyList<string>>? received;
    private readonly X509Certificate2 certificate;
    private readonly CancellationTokenSource stop = new();
    private readonly SemaphoreSlim clients = new(12);
    private readonly SemaphoreSlim transfer = new(1);
    private readonly object sync = new();
    private readonly HashSet<Task> active = [];
    private TcpListener? listener;
    private TcpListener? secondaryListener;
    private Task? accepting;
    private Task? secondaryAccepting;
    private Task? disposing;
    private int busyExchanges;

    public int Port { get; private set; }
    public string Fingerprint { get; }
    public ReceiverEvidence Evidence { get; } = new();

    public ReceiverServer(ReceiverOptions options, Func<TransferOffer, CancellationToken, Task<bool>> confirm,
        Action<string>? log = null, Action<IReadOnlyList<string>>? received = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(confirm);
        if (string.IsNullOrWhiteSpace(options.ReceiverName) || options.ReceiverName.Length > 128 ||
            options.ReceiverName.Any(char.IsControl) || string.IsNullOrWhiteSpace(options.SaveDirectory) ||
            options.Port is < 0 or > 65535 ||
            (options.SecondaryPort is int sec && sec is <= 0 or > 65535) ||
            options.MaxTransferBytes is < 1 or > 16L * 1024 * 1024 * 1024)
            throw new ArgumentException("Invalid receiver name, directory, port, or byte limit", nameof(options));
        this.options = options with { SaveDirectory = Path.GetFullPath(options.SaveDirectory) };
        this.confirm = confirm;
        this.log = log;
        this.received = received;
        // TLS-2 (owly / Apple AirDrop): ECDSA P-256 self-signed certificate. Imports natively into
        // Windows CNG (Microsoft Software Key Storage Provider) for both TLS 1.2 and TLS 1.3 in Schannel,
        // and halves the ServerHello..Finished flight size over 6 Mbps AWDL frames (~520 B vs ~1,150 B).
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=MarcoDrop", ecdsa, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
        using var generated = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
        var pfx = generated.Export(X509ContentType.Pfx);
        try { certificate = new X509Certificate2(pfx); }
        finally { CryptographicOperations.ZeroMemory(pfx); }
        Fingerprint = certificate.GetCertHashString(HashAlgorithmName.SHA256);
    }

    public Task StartAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (sync)
        {
            ObjectDisposedException.ThrowIf(disposing != null, this);
            if (listener != null) throw new InvalidOperationException("Receiver already started");
            var endpoint = new TcpListener(options.BindAddress, options.Port);
            TcpListener? aux = null;
            try
            {
                endpoint.Start(12);
                int primaryPort = ((IPEndPoint)endpoint.LocalEndpoint).Port;
                if (options.SecondaryPort is int secondary && secondary != primaryPort)
                {
                    var candidate = new TcpListener(options.BindAddress, secondary);
                    try
                    {
                        candidate.Start(12);
                        aux = candidate;
                    }
                    catch (SocketException) when (!options.BindAddress.IsIPv6LinkLocal)
                    {
                        candidate.Stop();
                    }
                    catch
                    {
                        candidate.Stop();
                        throw;
                    }
                }

                Port = primaryPort;
                listener = endpoint;
                accepting = Task.Run(() => AcceptAsync(endpoint, stop.Token));
                if (aux != null)
                {
                    secondaryListener = aux;
                    secondaryAccepting = Task.Run(() => AcceptAsync(aux, stop.Token));
                    try { log?.Invoke($"辅助直连发现端口已监听（{secondaryListener.LocalEndpoint}）"); } catch { }
                }
            }
            catch
            {
                aux?.Stop();
                endpoint.Stop();
                listener = null;
                secondaryListener = null;
                Port = 0;
                throw;
            }
        }
        return Task.CompletedTask;
    }

    private async Task AcceptAsync(TcpListener endpoint, CancellationToken token)
    {
        try
        {
            while (!token.IsCancellationRequested)
            {
                await clients.WaitAsync(token);
                TcpClient client;
                try { client = await endpoint.AcceptTcpClientAsync(token); }
                catch (SocketException se) when (!token.IsCancellationRequested &&
                    se.SocketErrorCode is not (SocketError.OperationAborted or SocketError.Interrupted or SocketError.InvalidArgument))
                {
                    clients.Release();
                    Report($"监听端口瞬时握手异常，继续监听（{se.SocketErrorCode}）");
                    continue;
                }
                catch { clients.Release(); throw; }
                var work = HandleAsync(client, token);
                lock (sync) active.Add(work);
                _ = work.ContinueWith(completed =>
                {
                    lock (sync) active.Remove(completed);
                    clients.Release();
                }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            }
        }
        catch (Exception e) when (token.IsCancellationRequested && e is OperationCanceledException or SocketException or ObjectDisposedException) { }
    }

    private async Task HandleAsync(TcpClient client, CancellationToken token)
    {
        using (client)
        using (var ttl = CancellationTokenSource.CreateLinkedTokenSource(token))
        using (var tls = new SslStream(client.GetStream(), false))
        {
            var clock = System.Diagnostics.Stopwatch.StartNew();
            long? askReplyFlushedAt = null, askHeadersAt = null, promptShownAt = null, promptAcceptedAt = null;
            DateTimeOffset tlsConnectedUtc = default, askHeadersUtc = default, askParsedUtc = default, promptShownUtc = default, promptAcceptedUtc = default, askReplyFlushedUtc = default;
            DateTimeOffset? discoverRepliedUtc = null;
            IncomingOffer? approved = null;
            bool reserved = false, discovered = false, connected = false, awaitingRequest = false, markedBusy = false;
            var phase = "TLS";
            var origin = PeerOrigin.Unknown;
            var source = "来源未确认";
            void SetBusy(bool wantBusy)
            {
                if (wantBusy == markedBusy) return;
                markedBusy = wantBusy;
                if (wantBusy)
                {
                    if (Interlocked.Increment(ref busyExchanges) == 1)
                    {
                        try { options.OnTransportBusyChanged?.Invoke(true); } catch { }
                    }
                }
                else
                {
                    if (Interlocked.Decrement(ref busyExchanges) == 0)
                    {
                        try { options.OnTransportBusyChanged?.Invoke(false); } catch { }
                    }
                }
            }
            try
            {
                try
                {
                    client.NoDelay = true;
                    // Bound TCP RCV.WND (~185 MSS segments) strictly inside MarcoPortDepth (256)
                    // so iOS 5 GHz 80 MHz slow-start bursts never overflow the radio RX ring.
                    client.ReceiveBufferSize = 256 * 1024;
                    client.SendBufferSize = 256 * 1024;
                }
                catch (SocketException) { }
                origin = PeerAddress.Classify(client.Client, options.BindAddress);
                if (origin == PeerOrigin.RemoteOnBoundLink) SetBusy(true);
                source = origin switch
                {
                    PeerOrigin.Local => "本机地址",
                    PeerOrigin.RemoteOnBoundLink => "链路对端",
                    _ => "来源未确认",
                };
                var remoteEp = client.Client.RemoteEndPoint as IPEndPoint;
                Action? discoverReplied = null;
                if (origin == PeerOrigin.RemoteOnBoundLink && remoteEp != null)
                {
                    try { discoverReplied = options.CaptureRemoteDiscover?.Invoke(remoteEp.Address); } catch { }
                }
                int localPort = (client.Client.LocalEndPoint as IPEndPoint)?.Port ?? 0;
                Report(remoteEp is not null
                    ? $"已收到 TCP 连接（{source}，[{remoteEp.Address}]:{remoteEp.Port} -> :{localPort}）"
                    : $"已收到 TCP 连接（{source}）");
                ttl.CancelAfter(TimeSpan.FromSeconds(25));
                await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = certificate,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    // Match Everyone-mode receivers (no peer client cert required): avoids Schannel
                    // sending an empty-CA CertificateRequest that stalls or resets iOS sharingd.
                    ClientCertificateRequired = false,
                    RemoteCertificateValidationCallback = (_, _, _, _) => true,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    AllowRenegotiation = false,
                }, ttl.Token);
                connected = true;
                tlsConnectedUtc = DateTimeOffset.UtcNow;
                Evidence.Record(origin, ReceiverStage.TlsEstablished);
                Report($"已建立加密连接（{tls.SslProtocol}，{source}）");
                var fingerprint = tls.RemoteCertificate?.GetCertHashString(HashAlgorithmName.SHA256) ?? "";
                var reader = new WireReader(tls, client.Client);
                while (true)
                {
                    bool browsing = discovered && approved == null;
                    if (browsing && origin == PeerOrigin.RemoteOnBoundLink) SetBusy(false);
                    ttl.CancelAfter(browsing ? TimeSpan.FromMinutes(5) : TimeSpan.FromSeconds(45));
                    awaitingRequest = true;
                    if (!await reader.WaitForRequestAsync(ttl.Token))
                    {
                        if (origin == PeerOrigin.RemoteOnBoundLink)
                            Report($"加密连接已正常关闭（{source}，discovered={discovered}）");
                        return;
                    }
                    awaitingRequest = false;
                    if (origin == PeerOrigin.RemoteOnBoundLink) SetBusy(true);
                    // Only discovery-idle time is excluded from the request deadline.
                    if (browsing) ttl.CancelAfter(TimeSpan.FromSeconds(45));
                    phase = "HTTP";
                    var req = await reader.RequestAsync(options.MaxTransferBytes + 64L * 1024 * 1024, ttl.Token);
                    if (req.Method is "GET" or "HEAD")
                    {
                        await RespondAsync(tls, 200, [], !req.KeepAlive, ttl.Token);
                        if (!req.KeepAlive) return;
                        continue;
                    }
                    long headersAt = clock.ElapsedMilliseconds;
                    var headersUtc = DateTimeOffset.UtcNow;
                    phase = req.Route;
                    if (req.Route == "/Discover") Report($"已收到设备发现请求头（Discover，{source}）");
                    if (req.Route == "/Ask") Report($"已收到收件请求头（Ask，{source}）");
                    if (req.Route == "/Upload")
                    {
                        if (approved == null) throw new WireFault(403, "No approved offer on this connection");
                        var transferHeader = req.Headers.GetValueOrDefault("TransferID");
                        if (approved.TransferId is { } expectedTransferId &&
                            (string.IsNullOrWhiteSpace(transferHeader) ||
                             !string.Equals(transferHeader.Trim(), expectedTransferId, StringComparison.OrdinalIgnoreCase)))
                            throw new WireFault(403, "Transfer identifier differs from approved offer");
                        if (askReplyFlushedAt is long flushedAt)
                            Report($"TIMING Upload askReplyToHeadersMs={headersAt - flushedAt}");
                        var type = req.Headers.GetValueOrDefault("Content-Type")?.Split(';')[0].Trim().ToLowerInvariant();
                        var encoding = type switch
                        {
                            "application/x-cpio" => ArchiveEncoding.Gzip,
                            "application/x-dvzip" => ArchiveEncoding.DvZip,
                            _ => throw new WireFault(415, string.IsNullOrEmpty(type) ? "Missing upload media type" : "Unsupported upload media type"),
                        };
                        Report($"已收到 {encoding} 上传（{source}）");
                        DateTimeOffset? uploadFirstPayloadUtc = null;
                        long lastRenewAt = long.MinValue;
                        long lastProgressBytes = 0;
                        long lastProgressAt = headersAt;
                        void RenewUploadDeadline()
                        {
                            uploadFirstPayloadUtc ??= DateTimeOffset.UtcNow;
                            long nowMs = clock.ElapsedMilliseconds;
                            if (nowMs - lastRenewAt >= 1000)
                            {
                                lastRenewAt = nowMs;
                                ttl.CancelAfter(options.UploadIdleTimeout);
                            }
                            long curBytes = req.Body.BytesRead;
                            if (curBytes - lastProgressBytes >= 25L * 1024 * 1024 ||
                                (nowMs - lastProgressAt >= 4000 && curBytes - lastProgressBytes >= 1024 * 1024))
                            {
                                double mib = curBytes / (1024.0 * 1024.0);
                                double elapsedSec = Math.Max(0.001, (nowMs - headersAt) / 1000.0);
                                double mbps = (curBytes * 8.0) / (elapsedSec * 1_000_000.0);
                                lastProgressBytes = curBytes;
                                lastProgressAt = nowMs;
                                Report($"上传进度：已接收 {mib:F1} MiB（平均 {mbps:F1} Mbps）");
                            }
                        }
                        req.Body.OnPayloadRead = RenewUploadDeadline;
                        ttl.CancelAfter(options.UploadIdleTimeout);
                        lastRenewAt = clock.ElapsedMilliseconds;
                        if (req.ExpectContinue) await ContinueAsync(tls, ttl.Token);
                        var saved = await options.FileAccessContext.RunAsync(() => ArchiveReceiver.SaveAsync(
                            req.Body, encoding, approved, options.SaveDirectory, options.MaxTransferBytes, ttl.Token));
                        ttl.CancelAfter(TimeSpan.FromSeconds(60));
                        long committedAt = clock.ElapsedMilliseconds;
                        var committedUtc = DateTimeOffset.UtcNow;
                        Evidence.Record(origin, ReceiverStage.FilesCommitted, saved.Count);
                        Report($"TIMING Upload headersToCommitMs={committedAt - headersAt} bodyBytes={req.Body.BytesRead}");
                        if (options.OnTransferCommitted is { } commitHandler)
                        {
                            try
                            {
                                var records = new List<CommittedFileRecord>(saved.Count);
                                foreach (var savedPath in saved)
                                {
                                    string fullPath = Path.GetFullPath(savedPath);
                                    using var fs = options.FileAccessContext.Run(() =>
                                        new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read));
                                    string sha256 = Convert.ToHexString(await SHA256.HashDataAsync(fs, ttl.Token));
                                    records.Add(new CommittedFileRecord(
                                        Path.GetFileName(fullPath), fullPath, fs.Length, sha256, committedUtc));
                                }
                                var transferOrigin = origin switch
                                {
                                    PeerOrigin.RemoteOnBoundLink => TransferOrigin.RemoteOnBoundLink,
                                    PeerOrigin.Local => TransferOrigin.Local,
                                    _ => TransferOrigin.Unknown,
                                };
                                string remoteIp = (client.Client.RemoteEndPoint as IPEndPoint)?.Address.ToString() ?? "";
                                var timings = (askHeadersAt is long ah && promptShownAt is long ps && promptAcceptedAt is long pa && askReplyFlushedAt is long af)
                                    ? new TransferTimings(
                                        encoding.ToString(), req.Body.BytesRead, tlsConnectedUtc, discoverRepliedUtc,
                                        askHeadersUtc, askParsedUtc, promptShownUtc, promptAcceptedUtc, askReplyFlushedUtc,
                                        headersUtc, uploadFirstPayloadUtc, committedUtc,
                                        Math.Max(0, ps - ah), Math.Max(0, pa - ps), Math.Max(0, af - pa),
                                        Math.Max(0, headersAt - af), Math.Max(0, committedAt - headersAt), Math.Max(0, committedAt - pa))
                                    : null;
                                commitHandler(new TransferCommitEvent(transferOrigin, remoteIp, fingerprint, approved.Sender, records, timings));
                            }
                            catch (Exception) { Report("收件已保存，提交回执记录失败"); }
                        }
                        try { received?.Invoke(saved); } catch (Exception) { Report("收件已保存，界面通知失败"); }
                        Report($"已接收 {saved.Count} 个文件");
                        if (reserved)
                        {
                            reserved = false;
                            transfer.Release();
                        }
                        await RespondAsync(tls, 200, [], true, ttl.Token);
                        await GracefulCloseAsync(client, tls);
                        return;
                    }

                    if (approved != null || req.Route == "/Discover" && discovered)
                        throw new WireFault(409, "Unexpected request order");
                    long? acceptedAt = null;
                    if (req.ExpectContinue) await ContinueAsync(tls, ttl.Token);
                    var reply = new Dictionary<string, object?>
                    {
                        ["ReceiverComputerName"] = options.ReceiverName,
                        ["ReceiverModelName"] = "MacBookPro18,3",
                        ["ReceiverMediaCapabilities"] = MediaCapabilities,
                    };
                    if (req.Route == "/Discover")
                    {
                        // Everyone-mode discovery publishes our name to every peer.
                        // Consume the bounded HTTP body without retaining identity records.
                        await req.Body.CopyToAsync(Stream.Null, ttl.Token);
                        discovered = true;
                        reply["StatusCode"] = 100L;
                        reply["IsAirDropable"] = true;
                    }
                    else
                    {
                        askHeadersAt = headersAt;
                        askHeadersUtc = headersUtc;
                        using var buffer = new MemoryStream();
                        await req.Body.CopyToAsync(buffer, ttl.Token);
                        long bodyReadAt = clock.ElapsedMilliseconds;
                        var bytes = buffer.ToArray();
                        var format = bytes.AsSpan().StartsWith("bplist00"u8) ? "binary plist" : "other";
                        phase = $"/Ask 清单解析 ({format}, {bytes.Length} bytes)";
                        var data = PlistCodec.Read(bytes);
                        var offer = IncomingOffer.Parse(data, options.MaxTransferBytes);
                        long parsedAt = clock.ElapsedMilliseconds;
                        askParsedUtc = DateTimeOffset.UtcNow;
                        Evidence.Record(origin, ReceiverStage.AskParsed);
                        Report($"TIMING Ask headersToBodyMs={bodyReadAt - headersAt} bodyBytes={bytes.Length} bodyToParsedMs={parsedAt - bodyReadAt}");
                        phase = "/Ask 已解析";
                        if (!await transfer.WaitAsync(0, ttl.Token)) throw new WireFault(429, "Another transfer is active");
                        reserved = true;
                        ttl.CancelAfter(TimeSpan.FromSeconds(45));
                        var prompt = new TransferOffer(offer.Sender, offer.Files.Select(f => f.Name).ToArray(), fingerprint);
                        using var dialog = CancellationTokenSource.CreateLinkedTokenSource(ttl.Token);
                        phase = "/Ask 收件确认";
                        Report($"收件请求已解析，开始请求用户确认（Ask，{source}，发送方={offer.Sender}，文件数={offer.Files.Count}）");
                        long confirmAt = clock.ElapsedMilliseconds;
                        promptShownAt = confirmAt;
                        promptShownUtc = DateTimeOffset.UtcNow;
                        bool accepted = await confirm(prompt, dialog.Token).WaitAsync(dialog.Token);
                        long decidedAt = clock.ElapsedMilliseconds;
                        Report($"TIMING Ask confirmationMs={decidedAt - confirmAt} accepted={(accepted ? 1 : 0)}");
                        if (!accepted)
                            throw new WireFault(403, "Transfer declined");
                        promptAcceptedAt = decidedAt;
                        promptAcceptedUtc = DateTimeOffset.UtcNow;
                        acceptedAt = decidedAt;
                        approved = offer;
                    }
                    await RespondAsync(tls, 200, PlistCodec.Write(reply), false, ttl.Token);
                    if (acceptedAt is long decisionAt)
                    {
                        askReplyFlushedAt = clock.ElapsedMilliseconds;
                        askReplyFlushedUtc = DateTimeOffset.UtcNow;
                        Report($"TIMING Ask decisionToReplyFlushMs={askReplyFlushedAt.Value - decisionAt}");
                    }
                    if (req.Route == "/Discover")
                    {
                        discoverRepliedUtc = DateTimeOffset.UtcNow;
                        Evidence.Record(origin, ReceiverStage.DiscoverReplied);
                        if (origin == PeerOrigin.RemoteOnBoundLink)
                        {
                            try { discoverReplied?.Invoke(); } catch { }
                            try { options.OnPeerDiscovered?.Invoke(); } catch { }
                        }
                    }
                    Report(req.Route == "/Discover" ? "已回复设备发现请求（Discover）" : "已同意此连接上的收件请求（Ask）");
                }
            }
            catch (Exception e)
            {
                // A peer that hasn't started a request has nothing to respond to.
                if (awaitingRequest)
                {
                    if (origin == PeerOrigin.RemoteOnBoundLink && !token.IsCancellationRequested)
                        Report($"空闲加密连接已断开（{source}，{e.GetType().Name}）");
                    return;
                }
                var code = e switch
                {
                    WireFault failure => failure.Status,
                    InvalidDataException or EndOfStreamException or DecoderFallbackException => 400,
                    OperationCanceledException => 408,
                    IOException => 500,
                    _ => 500,
                };
                if (!token.IsCancellationRequested && e is not EndOfStreamException)
                {
                    string innerNote = e.InnerException is { } ie
                        ? $" -> {ie.GetType().Name}:0x{ie.HResult:X8} {ie.Message}"
                        : $" {e.Message}";
                    Report(e is WireFault fault ? $"{phase}：{fault.Message}（HTTP {code}，{source}）" :
                        $"{phase} 未完成（{e.GetType().Name}，0x{e.HResult:X8}，{source}{innerNote}）");
                    if (connected)
                    {
                        try
                        {
                            using var end = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                            await RespondAsync(tls, code, [], true, end.Token);
                        }
                        catch (Exception) { }
                    }
                }
            }
            finally
            {
                SetBusy(false);
                if (reserved) transfer.Release();
            }
        }
    }

    private void Report(string text)
    {
        try { log?.Invoke(text); } catch (Exception) { }
    }

    private static Task ContinueAsync(Stream stream, CancellationToken token) =>
        stream.WriteAsync("HTTP/1.1 100 Continue\r\n\r\n"u8.ToArray(), token).AsTask();

    private static async Task GracefulCloseAsync(TcpClient client, SslStream tls)
    {
        try
        {
            using var closeCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(250));
            await tls.ShutdownAsync().WaitAsync(closeCts.Token);
        }
        catch (Exception) { }
        try { client.Client.Shutdown(SocketShutdown.Send); }
        catch (Exception) { }
        try
        {
            var sock = client.Client;
            if (sock.Available > 0 || sock.Poll(150_000, SelectMode.SelectRead))
            {
                var drain = new byte[4096];
                while (sock.Available > 0)
                {
                    if (sock.Receive(drain, 0, drain.Length, SocketFlags.None) <= 0) break;
                }
            }
        }
        catch (Exception) { }
    }

    private static async Task RespondAsync(Stream stream, int status, byte[] body, bool close, CancellationToken token)
    {
        var reason = status switch
        {
            200 => "OK", 400 => "Bad Request", 403 => "Forbidden", 404 => "Not Found", 405 => "Method Not Allowed",
            408 => "Request Timeout", 409 => "Conflict", 411 => "Length Required", 413 => "Content Too Large",
            415 => "Unsupported Media Type", 417 => "Expectation Failed", 429 => "Too Many Requests", _ => "Internal Server Error"
        };
        var header = $"HTTP/1.1 {status} {reason}\r\nContent-Length: {body.Length}\r\n" +
            $"Connection: {(close ? "close" : "keep-alive")}\r\n" +
            (body.Length == 0 ? "" : "Content-Type: application/octet-stream\r\n") + "\r\n";
        // All response bodies are small plists. Send each reply in one TLS write.
        var packet = new byte[Encoding.ASCII.GetByteCount(header) + body.Length];
        int headerBytes = Encoding.ASCII.GetBytes(header.AsSpan(), packet);
        body.CopyTo(packet, headerBytes);
        await stream.WriteAsync(packet, token);
        await stream.FlushAsync(token);
    }

    public ValueTask DisposeAsync()
    {
        lock (sync) return new ValueTask(disposing ??= Task.Run(ShutdownAsync));
    }

    private async Task ShutdownAsync()
    {
        await stop.CancelAsync();
        listener?.Stop();
        secondaryListener?.Stop();
        if (accepting != null) await accepting;
        if (secondaryAccepting != null) await secondaryAccepting;
        Task[] draining;
        lock (sync) draining = active.ToArray();
        await Task.WhenAll(draining);
        certificate.Dispose();
        stop.Dispose();
    }
}
