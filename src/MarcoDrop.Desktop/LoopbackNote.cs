using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using MarcoDrop.Protocol;

namespace MarcoDrop.Desktop;

internal static class LoopbackNote
{
    private const string FileName = "MarcoDrop 本机测试便笺.txt";
    private static readonly byte[] Note = Encoding.UTF8.GetBytes(
        "这是一张来自 MarcoDrop 的本机测试便笺。\r\n" +
        "你在这台电脑上确认了接收请求，这份文件已通过本机加密连接送达。\r\n");

    internal static async Task<HttpStatusCode> SendAsync(ReceiverServer server, CancellationToken token)
    {
        using var handler = new HttpClientHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            ServerCertificateCustomValidationCallback = (_, cert, _, _) =>
                cert?.GetCertHashString(HashAlgorithmName.SHA256) == server.Fingerprint
        };
        using var client = new HttpClient(handler)
        {
            BaseAddress = new Uri($"https://127.0.0.1:{server.Port}/"),
            Timeout = TimeSpan.FromSeconds(45)
        };
        var transferId = Guid.NewGuid();
        using var offer = new StringContent($"""
            <plist version="1.0"><dict>
              <key>SenderComputerName</key><string>本机测试</string>
              <key>TransferID</key><dict><key>id</key><string>{transferId:D}</string></dict>
              <key>Files</key><array><dict>
                <key>FileName</key><string>{FileName}</string>
                <key>FileSize</key><integer>{Note.Length}</integer>
              </dict></array>
            </dict></plist>
            """, Encoding.UTF8, "application/octet-stream");
        using var answer = await client.PostAsync("Ask", offer, token);
        if (answer.StatusCode != HttpStatusCode.OK) return answer.StatusCode;

        using var upload = new HttpRequestMessage(HttpMethod.Post, "Upload");
        upload.Headers.Add("TransferID", transferId.ToString("D"));
        upload.Content = new ByteArrayContent(CreateArchive());
        upload.Content.Headers.ContentType = new MediaTypeHeaderValue("application/x-cpio");
        using var delivery = await client.SendAsync(upload, token);
        delivery.EnsureSuccessStatusCode();
        return delivery.StatusCode;
    }

    private static byte[] CreateArchive()
    {
        using var output = new MemoryStream();
        using (var gzip = new GZipStream(output, CompressionLevel.Fastest, leaveOpen: true))
        {
            WriteEntry(gzip, FileName, Note, 1);
            WriteEntry(gzip, "TRAILER!!!", [], 2);
        }
        return output.ToArray();
    }

    private static void WriteEntry(Stream output, string name, byte[] content, int inode)
    {
        var path = Encoding.UTF8.GetBytes(name + '\0');
        // POSIX odc stores numeric fields in fixed-width ASCII octal, without entry padding.
        static string Octal(int value, int width) => Convert.ToString(value, 8).PadLeft(width, '0');
        var header = "070707" + "000000" + Octal(inode, 6) + "100644" + "000000" + "000000"
            + "000001" + "000000" + "00000000000" + Octal(path.Length, 6) + Octal(content.Length, 11);
        output.Write(Encoding.ASCII.GetBytes(header));
        output.Write(path);
        output.Write(content);
    }
}
