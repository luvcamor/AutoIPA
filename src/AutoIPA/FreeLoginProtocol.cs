using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

namespace AutoIPA;

internal sealed class FreeLoginRequired() : UserError("请登录普通 Apple 账号，然后继续签名。");
internal sealed class UsbDriverError() : UserError("Windows 没有运行 Apple 的 iPhone 连接服务。可以先重新插拔 USB；仍不行再获取 Apple Devices，安装后重试。");
internal sealed partial class FreeCommands
{
    internal async Task<bool> Login(string email, string password, string? verificationCode)
    {
        var args = new List<string> { "login", "--email", email };
        if (!string.IsNullOrEmpty(verificationCode)) { args.Add("--code"); args.Add(verificationCode); }
        var info = StartInfo(["serve"]);
        info.RedirectStandardInput = true;
        info.StandardInputEncoding = new UTF8Encoding(false);
        using var p = Process.Start(info) ?? throw new UserError("无法启动内置登录组件。");
        using var timer = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        var stop = timer.Token;
        var stderr = DrainProgress(p.StandardError, null, stop);
        try
        {
            // Use the provider's official stdio protocol. Credentials never enter the executable's args, a file, or a log.
            var request = JsonSerializer.Serialize(new { id = 1, args, env = new Dictionary<string, string> { ["IPASIDE_APPLE_PASSWORD"] = password } });
            await p.StandardInput.WriteLineAsync(request.AsMemory(), stop);
            await p.StandardInput.FlushAsync(stop);
            while (await p.StandardOutput.ReadLineAsync(stop) is { } line)
            {
                using var doc = JsonDocument.Parse(line);
                var frame = doc.RootElement;
                if (FreeWorkflow.Text(frame, "type") != "result" || !frame.TryGetProperty("id", out var id) || id.GetInt32() != 1) continue;
                if (!frame.TryGetProperty("ok", out var ok) || ok.ValueKind != JsonValueKind.True)
                    throw LoginError(FreeWorkflow.Text(frame, "error"));
                var result = frame.GetProperty("data");
                p.StandardInput.Close();
                await p.WaitForExitAsync(stop);
                await stderr;
                return FreeWorkflow.Text(result, "status") switch
                {
                    "authenticated" => true,
                    "2fa_required" => false,
                    _ => throw new UserError("Apple 未返回可识别的登录结果，请稍后重试。")
                };
            }
            throw new UserError("内置登录组件提前结束，请重新打开 AutoIPA 后重试。");
        }
        catch (OperationCanceledException) { throw new UserError("连接 Apple 超时，请检查网络后重试。"); }
        catch (JsonException) { throw new UserError("无法读取内置登录结果，请重新打开 AutoIPA 后重试。"); }
        finally
        {
            try { if (!p.HasExited) p.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
            timer.Cancel();
            try { await stderr; } catch (OperationCanceledException) { } catch (IOException) { }
        }
    }
    private static UserError LoginError(string? message)
    {
        var s = message?.ToLowerInvariant() ?? "";
        if (s.Contains("verification code") || s.Contains("2fa") || s.Contains("security code"))
            return new("Apple 未接受验证码。请核对最新验证码；过期可返回重新登录。");
        if (s.Contains("anisette") || s.Contains("network") || s.Contains("timeout") || s.Contains("connection"))
            return new("无法连接 Apple 登录服务，请确认网络正常后重试。");
        return new("Apple 未接受登录，请检查账号和密码，或先在 Apple 设备上确认该账号可正常登录。");
    }
    internal static async Task RequireUsbService()
    {
        using var socket = new TcpClient();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(1));
        try { await socket.ConnectAsync(IPAddress.Loopback, 27015, timeout.Token); }
        catch (SocketException) { throw new UsbDriverError(); }
        catch (OperationCanceledException) { throw new UsbDriverError(); }
    }
}
