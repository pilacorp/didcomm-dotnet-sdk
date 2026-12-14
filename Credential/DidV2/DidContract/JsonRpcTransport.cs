using System.IO.Pipes;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Pila.CredentialSdk.DidComm.Credential.Common.Util;

namespace Pila.CredentialSdk.DidComm.Credential.DidV2.DidContract;

/// <summary>
/// One JSON-RPC exchange over what go-ethereum's <c>rpc.Dial</c> accepts: http(s), ws(s), or the path of an IPC
/// socket (a Unix socket, or a <c>\\.\pipe\name</c> on Windows).
/// </summary>
internal static class JsonRpcTransport
{
    private const int MaxMessageBytes = 32 * 1024 * 1024; // go-ethereum's websocket read limit; IPC has none
    private static readonly HttpClient Http = new();

    // As Go's url.Parse: a leading "name:" is the scheme (so "localhost:8545" is refused); without one it is a path.
    private static string Scheme(string url) =>
        Regex.Match(url, "^[A-Za-z][A-Za-z0-9+.-]*(?=:)").Value.ToLowerInvariant();

    // Without a scheme url.Parse also refuses a first path segment with a colon ("127.0.0.1:8545", "[::1]:8545"): it would
    // read as a scheme, and no IPC path is meant by it.
    public static bool Supports(string url)
    {
        var scheme = Scheme(url);
        if (scheme != "") return scheme is "http" or "https" or "ws" or "wss";
        var path = url.Split('#')[0].Split('?')[0];
        return path.StartsWith('/') || !path.Split('/')[0].Contains(':');
    }

    // ponytail: ws and IPC open one connection per request where Go keeps one; pool them if call volume matters.
    public static async Task<byte[]> SendAsync(string url, string body, CancellationToken ct = default, TimeSpan? deadline = null)
    {
        if (!Supports(url)) throw new InvalidOperationException($"no known transport for URL \"{url}\"");
        var scheme = Scheme(url);
        if (scheme is "http" or "https")
        {
            // As net/http: user:password in the URL is sent as Basic authorization.
            var target = new Uri(url);
            using var message = new HttpRequestMessage(HttpMethod.Post, target)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json"),
                Headers = { Authorization = GoHttp.BasicAuthorization(target) },
            };
            using var response = await Http.SendAsync(message, ct).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            return await response.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
        }
        // The HttpClient above stops at its Timeout; a ws or IPC node that takes the connection and never replies gets the same.
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(deadline ?? Http.Timeout);
        var request = Encoding.UTF8.GetBytes(body);
        try
        {
            return scheme.Length > 0
                ? await WebSocketAsync(new Uri(url), request, limit.Token).ConfigureAwait(false)
                : await IpcAsync(url, request, limit.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new TimeoutException("the node did not reply in time");
        }
    }

    private static async Task<byte[]> WebSocketAsync(Uri url, byte[] request, CancellationToken ct)
    {
        using var socket = new ClientWebSocket();
        // As go-ethereum's wsClientHeaders: the userinfo moves into a Basic header and out of the URL.
        if (GoHttp.BasicAuthorization(url, asWebSocket: true) is { } authorization)
        {
            socket.Options.SetRequestHeader("Authorization", authorization.ToString());
            url = new UriBuilder(url) { UserName = "", Password = "" }.Uri;
        }
        await socket.ConnectAsync(url, ct).ConfigureAwait(false);
        await socket.SendAsync(request, WebSocketMessageType.Text, true, ct).ConfigureAwait(false);
        var reply = new MemoryStream();
        var buffer = new byte[16 * 1024];
        while (true)
        {
            var part = await socket.ReceiveAsync(buffer.AsMemory(), ct).ConfigureAwait(false);
            if (part.MessageType == WebSocketMessageType.Close) throw new InvalidOperationException("connection closed");
            Append(reply, buffer, part.Count, MaxMessageBytes);
            if (part.EndOfMessage) return reply.ToArray();
        }
    }

    private static async Task<byte[]> IpcAsync(string path, byte[] request, CancellationToken ct)
    {
        const string pipePrefix = @"\\.\pipe\";
        Stream stream;
        if (path.StartsWith(pipePrefix, StringComparison.Ordinal))
        {
            var pipe = new NamedPipeClientStream(".", path[pipePrefix.Length..], PipeDirection.InOut, PipeOptions.Asynchronous);
            await pipe.ConnectAsync(ct).ConfigureAwait(false);
            stream = pipe;
        }
        else
        {
            var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(path), ct).ConfigureAwait(false);
            stream = new NetworkStream(socket, ownsSocket: true);
        }
        await using (stream.ConfigureAwait(false))
        {
            await stream.WriteAsync(request, ct).ConfigureAwait(false);
            // An IPC reply is a bare JSON value with no framing: read until one is complete.
            var reply = new MemoryStream();
            var buffer = new byte[16 * 1024];
            while (true)
            {
                var read = await stream.ReadAsync(buffer, ct).ConfigureAwait(false);
                if (read == 0) throw new InvalidOperationException("connection closed before a complete reply");
                Append(reply, buffer, read, int.MaxValue);
                if (IsCompleteValue(reply.GetBuffer().AsSpan(0, (int)reply.Length))) return reply.ToArray();
            }
        }
    }

    private static void Append(MemoryStream reply, byte[] buffer, int count, int limit)
    {
        if (reply.Length + count > limit) throw new InvalidOperationException("reply too large");
        reply.Write(buffer, 0, count);
    }

    private static bool IsCompleteValue(ReadOnlySpan<byte> json)
    {
        var reader = new Utf8JsonReader(json, isFinalBlock: false, default);
        return reader.Read() && reader.TrySkip();
    }
}
