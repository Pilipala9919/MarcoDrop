using System.Globalization;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace MarcoDrop.Protocol;

public enum SendStage { Connecting, Discovering, AwaitingAcceptance, Uploading, AwaitingReceipt, Completed }
public enum DiscoverOutcome { Confirmed, Refused, NoVisibleName, InvalidReply, TimedOut, TransportFailed, TlsFailed }
public sealed record SendProgress(SendStage Stage, long BytesSent, long TotalBytes, string? ReceiverName = null);
public sealed record SentFileEvidence(string FileName, string FullPath, long Bytes, string Sha256);
public sealed record SendReceipt(string ReceiverName, long BytesSent)
{
    public string Origin { get; init; } = "Unknown";
    public string TransferId { get; init; } = "";
    public string LocalAddress { get; init; } = "";
    public string PeerAddress { get; init; } = "";
    public int PeerPort { get; init; }
    public string PeerFingerprint { get; init; } = "";
    public int UploadStatus { get; init; }
    public DateTimeOffset UploadStartedUtc { get; init; }
    public DateTimeOffset AcknowledgedUtc { get; init; }
    public IReadOnlyList<SentFileEvidence> Files { get; init; } = [];
}
/// <summary>An actual Discover reply, bound to this local interface, service identity,
/// advertised peer endpoint and the TLS certificate observed on that connection.</summary>
public sealed class AirDropDiscoveredReceiver
{
    private readonly long observed = Stopwatch.GetTimestamp();
    private int used;
    public string Name { get; }
    public bool IsCurrent => Volatile.Read(ref used) == 0 && Stopwatch.GetElapsedTime(observed) < TimeSpan.FromMinutes(2);
    internal IPAddress Local { get; }
    internal IPEndPoint Peer { get; }
    internal string SenderName { get; }
    internal string ServiceId { get; }
    internal byte[] Fingerprint { get; }
    internal AirDropDiscoveredReceiver(string name, IPAddress local, IPEndPoint peer,
        string senderName, string serviceId, byte[] fingerprint)
    {
        Name = name;
        Local = new IPAddress(local.GetAddressBytes(), local.ScopeId);
        Peer = new IPEndPoint(new IPAddress(peer.Address.GetAddressBytes(), peer.Address.ScopeId), peer.Port);
        SenderName = senderName;
        ServiceId = serviceId;
        Fingerprint = fingerprint;
    }
    internal void Consume()
    {
        if (!IsCurrent || Interlocked.Exchange(ref used, 1) != 0)
            throw new InvalidOperationException("设备发现记录已使用或过期，请重新查找。");
    }
}
public sealed class AirDropSendException(string route, int statusCode, string message) : IOException(message)
{
    public string Route { get; } = route;
    public int StatusCode { get; } = statusCode;
    internal bool Refused { get; init; }
}

public static class AirDropSender
{
    // Bonjour candidates are not yet visible receivers (DISC-1). Allow one short
    // retry while a receiver wakes. A definite refusal never triggers another POST.
    public static async Task<AirDropDiscoveredReceiver?> DiscoverAsync(IPAddress localAddress, IPEndPoint peer,
        string senderName, string senderServiceId, CancellationToken cancellationToken,
        Func<IPEndPoint, int, IDisposable>? openOutbound = null)
    {
        for (int attempt = 0; attempt < 2; attempt++)
        {
            var probe = await ProbeReceiverAsync(localAddress, peer, senderName, senderServiceId, cancellationToken, openOutbound);
            if (probe.Outcome is DiscoverOutcome.Confirmed or DiscoverOutcome.Refused or DiscoverOutcome.InvalidReply)
                return probe.Receiver;
            if (attempt == 0) await Task.Delay(350, cancellationToken);
        }
        cancellationToken.ThrowIfCancellationRequested();
        return null;
    }

    public static async Task<(DiscoverOutcome Outcome, AirDropDiscoveredReceiver? Receiver)> ProbeReceiverAsync(
        IPAddress localAddress, IPEndPoint peer, string senderName, string senderServiceId,
        CancellationToken cancellationToken, Func<IPEndPoint, int, IDisposable>? openOutbound = null)
    {
        ValidateEndpoints(localAddress, peer);
        var sender = SenderInfo(senderName, senderServiceId);
        cancellationToken.ThrowIfCancellationRequested();
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(TimeSpan.FromSeconds(3));
        try
        {
            var receiver = await DiscoverOnceAsync(localAddress, peer, sender, openOutbound, null, limit.Token);
            return (DiscoverOutcome.Confirmed, receiver);
        }
        catch (AirDropSendException ex) when (ex.Refused || ex.StatusCode is 401 or 403) { return (DiscoverOutcome.Refused, null); }
        catch (AirDropSendException ex) when (ex.StatusCode == 200) { return (DiscoverOutcome.NoVisibleName, null); }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && limit.IsCancellationRequested)
        { return (DiscoverOutcome.TimedOut, null); }
        catch (Exception ex) when (ex is InvalidDataException or WireFault) { return (DiscoverOutcome.InvalidReply, null); }
        catch (AuthenticationException) { return (DiscoverOutcome.TlsFailed, null); }
        catch (Exception ex) when (ex is IOException or SocketException) { return (DiscoverOutcome.TransportFailed, null); }
    }

    private static async Task<AirDropDiscoveredReceiver> DiscoverOnceAsync(IPAddress local, IPEndPoint peer,
        Dictionary<string, object?> sender, Func<IPEndPoint, int, IDisposable>? openOutbound,
        Action? connected, CancellationToken token)
    {
        using var connection = await PeerConnection.ConnectAsync(local, peer, openOutbound, null, token);
        connected?.Invoke();
        var reply = await connection.PostPlistAsync("/Discover", sender, token);
        return new(AllowedReceiver("/Discover", reply), local, peer, (string)sender["SenderComputerName"]!,
            (string)sender["SenderID"]!, connection.Fingerprint);
    }

    private static void ValidateEndpoints(IPAddress localAddress, IPEndPoint peer)
    {
        ArgumentNullException.ThrowIfNull(localAddress);
        ArgumentNullException.ThrowIfNull(peer);
        if (peer.Port == 0 || !((localAddress.Equals(IPAddress.IPv6Loopback) && peer.Address.Equals(IPAddress.IPv6Loopback))
            || (localAddress.IsIPv6LinkLocal && peer.Address.IsIPv6LinkLocal && localAddress.ScopeId != 0 &&
                localAddress.ScopeId == peer.Address.ScopeId && !localAddress.Equals(peer.Address))))
            throw new ArgumentException("请选择同一无线接口上发现的 IPv6 设备。", nameof(peer));
    }

    private static Dictionary<string, object?> SenderInfo(string name, string? serviceId)
    {
        if (string.IsNullOrWhiteSpace(name)) throw new ArgumentException("请指定发送设备名称。", nameof(name));
        if (serviceId != null && (serviceId.Length != 12 || !serviceId.All(char.IsAsciiHexDigit)))
            throw new ArgumentException("隔空投送服务 ID 应为 12 位十六进制数。", nameof(serviceId));
        return new()
        {
            ["SenderComputerName"] = name, ["SenderModelName"] = "Windows PC",
            ["SenderID"] = serviceId ?? Convert.ToHexString(RandomNumberGenerator.GetBytes(6)).ToLowerInvariant()
        };
    }

    public static Task<SendReceipt> SendAsync(IPAddress localAddress, IPEndPoint peer, string senderName,
        IReadOnlyList<string> files, IProgress<SendProgress>? progress = null, CancellationToken cancellationToken = default,
        Func<IPEndPoint, int, IDisposable>? openOutbound = null, bool? peerSupportsDvZip = null,
        string? senderServiceId = null, AirDropDiscoveredReceiver? discovered = null, TransferFileAccess? fileAccess = null)
        => SendCoreAsync(localAddress, peer, senderName, files, progress, cancellationToken, openOutbound,
            peerSupportsDvZip, senderServiceId, discovered, fileAccess, preferSmallerBlocks: false);

    internal static async Task<SendReceipt> SendCoreAsync(IPAddress localAddress, IPEndPoint peer, string senderName,
        IReadOnlyList<string> files, IProgress<SendProgress>? progress, CancellationToken cancellationToken,
        Func<IPEndPoint, int, IDisposable>? openOutbound, bool? peerSupportsDvZip,
        string? senderServiceId, AirDropDiscoveredReceiver? discovered, TransferFileAccess? fileAccess, bool preferSmallerBlocks)
    {
        ValidateEndpoints(localAddress, peer);
        ArgumentNullException.ThrowIfNull(files);
        if (files.Count is < 1 or > 64) throw new ArgumentException("每次可发送 1 到 64 个文件。", nameof(files));
        if (discovered != null && (!discovered.Local.Equals(localAddress) || !discovered.Peer.Equals(peer) ||
            !string.Equals(discovered.SenderName, senderName, StringComparison.Ordinal) ||
            senderServiceId != null && !string.Equals(discovered.ServiceId, senderServiceId, StringComparison.Ordinal)))
            throw new ArgumentException("设备发现记录与此次连接不匹配，请重新查找。", nameof(discovered));
        cancellationToken.ThrowIfCancellationRequested();
        var sources = new List<SendFile>(files.Count);
        long total = 0;
        long sent = 0;
        string? receiver = null;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        try
        {
            foreach (var path in files)
            {
                cancellationToken.ThrowIfCancellationRequested();
                // All later reads use this already-authorized handle, never reopen by path.
                var source = (fileAccess ?? TransferFileAccess.CurrentProcess).Run(() => SendFile.Open(path));
                sources.Add(source);
                total = checked(total + source.Length);
            }
            if (total > 4L * 1024 * 1024 * 1024) throw new ArgumentException("一次投送最多支持 4 GiB。", nameof(files));
            var offer = sources.Select(f => (object?)f.Manifest()).ToList();
            string transferId = Guid.NewGuid().ToString("D").ToUpperInvariant();
            var sender = SenderInfo(senderName, senderServiceId ?? discovered?.ServiceId);
            var ask = new Dictionary<string, object?>(sender)
            {
                ["TransferID"] = new Dictionary<string, object?> { ["id"] = transferId },
                ["TransferType"] = new Dictionary<string, object?> { ["files"] = new Dictionary<string, object?>() },
                ["BundleID"] = "org.marcodrop.desktop", ["ConvertMediaFormats"] = false,
                ["Files"] = offer, ["Items"] = new List<object?>(),
            };
            try { _ = IncomingOffer.Parse(ask, 4L * 1024 * 1024 * 1024); }
            catch (WireFault e) { throw new ArgumentException($"投送清单无效（{e.Message}）。", nameof(files), e); }
            Report(SendStage.Connecting);
            deadline.CancelAfter(TimeSpan.FromSeconds(15));
            discovered ??= await DiscoverOnceAsync(localAddress, peer, sender, openOutbound,
                () => Report(SendStage.Discovering), deadline.Token);
            discovered.Consume();
            receiver = discovered.Name;
            deadline.CancelAfter(TimeSpan.FromSeconds(15));
            using var connection = await PeerConnection.ConnectAsync(localAddress, peer, openOutbound, discovered.Fingerprint, deadline.Token);
            Report(SendStage.AwaitingAcceptance);
            deadline.CancelAfter(TimeSpan.FromSeconds(50));
            var accepted = await connection.PostPlistAsync("/Ask", ask, deadline.Token);
            receiver = AllowedReceiver("/Ask", accepted);
            Report(SendStage.Uploading);
            deadline.CancelAfter(TimeSpan.FromMinutes(3));
            bool dvZip = peerSupportsDvZip ?? true;
            var header = "POST /Upload HTTP/1.1\r\nUser-Agent: AirDrop/1.0\r\nTransferID: " + transferId +
                "\r\nTotalBytes: " + total.ToString(CultureInfo.InvariantCulture) + "\r\nContent-Type: " +
                (dvZip ? "application/x-dvzip" : "application/x-cpio") + "\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n";
            var uploadStarted = DateTimeOffset.UtcNow;
            await connection.Stream.WriteAsync(Encoding.ASCII.GetBytes(header), deadline.Token);
            long lastProgressAt = 0;
            var sentFiles = await OutgoingArchive.WriteAsync(connection.Stream, sources, dvZip, n =>
            {
                deadline.CancelAfter(TimeSpan.FromMinutes(3));
                sent += n;
                long now = Stopwatch.GetTimestamp();
                if (sent == n || sent == total || Stopwatch.GetElapsedTime(lastProgressAt, now) >= TimeSpan.FromMilliseconds(100))
                {
                    lastProgressAt = now;
                    Report(SendStage.Uploading);
                }
            }, deadline.Token, preferSmallerBlocks && openOutbound != null && localAddress.IsIPv6LinkLocal);
            Report(SendStage.AwaitingReceipt);
            deadline.CancelAfter(TimeSpan.FromSeconds(35));
            if ((await connection.ResponseAsync("/Upload", deadline.Token)).Length != 0)
                throw new InvalidDataException("对端上传回执格式无效，无法确认投送完成。");
            var acknowledged = DateTimeOffset.UtcNow;
            Report(SendStage.Completed);
            return new SendReceipt(receiver, sent)
            {
                Origin = connection.Origin(localAddress), TransferId = transferId,
                LocalAddress = localAddress.ToString(), PeerAddress = peer.Address.ToString(), PeerPort = peer.Port,
                PeerFingerprint = Convert.ToHexString(connection.Fingerprint), UploadStatus = 200,
                UploadStartedUtc = uploadStarted, AcknowledgedUtc = acknowledged, Files = sentFiles
            };
        }
        catch (OperationCanceledException e) when (!cancellationToken.IsCancellationRequested && deadline.IsCancellationRequested)
        {
            throw new TimeoutException("等待对端响应超时，未取得投送完成回执。", e);
        }
        finally { foreach (var file in sources) file.Dispose(); }

        void Report(SendStage stage) => progress?.Report(new SendProgress(stage, sent, total, receiver));
    }

    private static string AllowedReceiver(string route, Dictionary<string, object?> reply)
    {
        if (reply.GetValueOrDefault("IsAirDropable") is false || reply.GetValueOrDefault("StatusCode") is long code && code >= 400)
            throw new AirDropSendException(route, 200, "对端当前不接受此次投送。") { Refused = true };
        if (reply.GetValueOrDefault("ReceiverComputerName") is not string name || string.IsNullOrWhiteSpace(name) ||
            name.Length > 128 || name.Any(char.IsControl) || !name.EnumerateRunes().Any(rune =>
                !Rune.IsWhiteSpace(rune) && Rune.GetUnicodeCategory(rune) is not
                    (UnicodeCategory.Format or UnicodeCategory.NonSpacingMark or UnicodeCategory.EnclosingMark or UnicodeCategory.SpacingCombiningMark)))
            throw new AirDropSendException(route, 200, "对端没有确认可接收。若设备要求 Apple 隔空投送代码，当前发送端尚未支持配对。");
        return name;
    }

    private sealed class PeerConnection(Socket socket, IDisposable? lease, SslStream tls, byte[] fingerprint) : IDisposable
    {
        internal SslStream Stream => tls;
        internal byte[] Fingerprint => fingerprint;
        internal string Origin(IPAddress local) => IPAddress.IsLoopback(local) ? "Loopback" :
            PeerAddress.Classify(socket, local).ToString();
        private readonly WireReader reader = new(tls);

        internal static async Task<PeerConnection> ConnectAsync(IPAddress local, IPEndPoint peer,
            Func<IPEndPoint, int, IDisposable>? register, byte[]? expected, CancellationToken token)
        {
            var socket = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            IDisposable? lease = null;
            SslStream? tls = null;
            try
            {
                socket.Bind(new IPEndPoint(local, 0));
                lease = register?.Invoke(peer, ((IPEndPoint)socket.LocalEndPoint!).Port);
                await socket.ConnectAsync(peer, token);
                byte[]? actual = null;
                // In Everyone mode the first certificate is scoped to the nearby peer
                // selected by the user. Pin it across discovery and transfer; no Apple
                // account, CA trust entry, credentials, redirects, or HTTP proxy.
                tls = new SslStream(new NetworkStream(socket, ownsSocket: false), false, (_, certificate, _, _) =>
                {
                    actual = certificate?.GetCertHash(HashAlgorithmName.SHA256);
                    return actual != null && (expected == null || CryptographicOperations.FixedTimeEquals(expected, actual));
                });
                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = "airdrop.local", EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck, AllowTlsResume = false, AllowRenegotiation = false,
                }, token);
                return new PeerConnection(socket, lease, tls, actual ?? throw new AuthenticationException("对端没有提供证书。"));
            }
            catch { try { tls?.Dispose(); } finally { socket.Dispose(); lease?.Dispose(); } throw; }
        }

        internal async Task<Dictionary<string, object?>> PostPlistAsync(string route, Dictionary<string, object?> data, CancellationToken token)
        {
            var body = PlistCodec.Write(data);
            var head = Encoding.ASCII.GetBytes($"POST {route} HTTP/1.1\r\nUser-Agent: AirDrop/1.0\r\n" +
                $"Content-Type: application/octet-stream\r\nConnection: keep-alive\r\nContent-Length: {body.Length.ToString(CultureInfo.InvariantCulture)}\r\n\r\n");
            await tls.WriteAsync(head, token);
            await tls.WriteAsync(body, token);
            return PlistCodec.Read(await ResponseAsync(route, token));
        }

        internal async Task<byte[]> ResponseAsync(string route, CancellationToken token)
        {
            const int limit = 1024 * 1024;
            var line = await reader.LineAsync(1024, token);
            var fields = line.Split(' ', 3);
            if (fields.Length < 2 || fields[0] is not ("HTTP/1.1" or "HTTP/1.0") || fields[1].Length != 3 ||
                !int.TryParse(fields[1], NumberStyles.None, CultureInfo.InvariantCulture, out int status))
                throw new InvalidDataException("对端 HTTP 回执格式无效。");
            if (status != 200) throw new AirDropSendException(route, status, status is 401 or 403
                ? $"对端未同意此次请求（{route}，HTTP {status}）。若对端要求隔空投送代码，此版本尚未支持配对。"
                : $"对端返回 {route} HTTP {status}，未确认投送。");
            var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            int bytes = 0;
            while ((line = await reader.LineAsync(4096, token)).Length != 0)
            {
                int colon = line.IndexOf(':');
                if (colon <= 0 || (bytes += line.Length) > 16384 || headers.Count >= 50 ||
                    !headers.TryAdd(line[..colon], line[(colon + 1)..].Trim())) throw new InvalidDataException("对端 HTTP 标头无效。");
            }
            bool chunked = headers.TryGetValue("Transfer-Encoding", out var transfer);
            bool hasLength = headers.TryGetValue("Content-Length", out var rawLength);
            long length = 0;
            if (chunked && (hasLength || !string.Equals(transfer, "chunked", StringComparison.OrdinalIgnoreCase)) ||
                hasLength && (!long.TryParse(rawLength, NumberStyles.None, CultureInfo.InvariantCulture, out length) || length > limit))
                throw new InvalidDataException("对端返回的数据长度无效。");
            if (!chunked && !hasLength) throw new InvalidDataException("对端未提供完整的 HTTP 回执边界。");
            using var body = new WireBody(reader, chunked, length, limit);
            using var output = new MemoryStream();
            await body.CopyToAsync(output, token);
            return output.ToArray();
        }

        public void Dispose()
        {
            try { tls.Dispose(); } finally { socket.Dispose(); lease?.Dispose(); }
        }
    }
}
