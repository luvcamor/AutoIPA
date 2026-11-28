using System.Diagnostics;
using System.Text;
using System.Text.Json;

namespace AutoIPA;

internal record FreeEngine(string Gui, string Python, string Root, string? StateRoot = null)
{
    internal const string AppleDevices = "https://apps.microsoft.com/detail/9np83lwlpz9k";
    internal static FreeEngine? Find()
    {
        foreach (var root in new[] { Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs"),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles) }.Where(x => !string.IsNullOrEmpty(x)))
        {
            var dir = Path.Combine(root, "iPASide");
            var app = Path.Combine(dir, "iPASide.exe");
            var python = Path.Combine(dir, "engine", "python", "python.exe");
            if (File.Exists(app) && File.Exists(python)) return new(app, python, dir);
        }
        return null;
    }
    internal static void OpenPage(string url) => Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
}
internal interface IFreeCommands
{
    Task<JsonElement> Call(string[] command, IProgress<string>? progress = null);
}
internal sealed partial class FreeCommands(FreeEngine exe) : IFreeCommands
{
    private ProcessStartInfo StartInfo(IEnumerable<string> command)
    {
        var info = new ProcessStartInfo(exe.Python)
        {
            WorkingDirectory = exe.Root, UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8
        };
        if (exe.StateRoot is not null) info.Environment["LOCALAPPDATA"] = exe.StateRoot;
        foreach (var arg in new[] { "-E", "-u", "-X", "utf8", "-m", "ipaside_engine" }.Concat(command)) info.ArgumentList.Add(arg);
        return info;
    }
    public async Task<JsonElement> Call(string[] command, IProgress<string>? progress = null)
    {
        var info = StartInfo(command.Append("--json"));
        using var p = Process.Start(info) ?? throw new UserError("无法启动内置签名组件，请重新下载 AutoIPA.exe。");
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(command[0] is "sideload" or "refresh" ? 12 : 1));
        var stdout = ReadOutput(p.StandardOutput, timeout.Token);
        var stderr = DrainProgress(p.StandardError, progress, timeout.Token);
        try
        {
            await p.WaitForExitAsync(timeout.Token);
            var text = await stdout;
            await stderr;
            try
            {
                using var doc = JsonDocument.Parse(text);
                var root = doc.RootElement;
                if (p.ExitCode != 0 || FreeWorkflow.Text(root, "status") == "error")
                    throw FreeWorkflow.ProviderFailure(FreeWorkflow.Text(root, "error"));
                return root.Clone();
            }
            catch (JsonException)
            { throw new UserError("无法读取内置签名组件的结果。请检查连接和网络后重试。"); }
        }
        catch (OperationCanceledException)
        {
            try { if (!p.HasExited) p.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
            throw new UserError("签名或安装超时。请先检查 iPhone 上是否已经出现应用，再决定是否重试。");
        }
    }
    private static async Task<string> ReadOutput(StreamReader r, CancellationToken token)
    {
        var b = new StringBuilder(); char[] buffer = new char[4096]; bool overflow = false;
        while (true)
        {
            var n = await r.ReadAsync(buffer.AsMemory(), token);
            if (n == 0) break;
            if (!overflow && b.Length + n <= 12_000_000) b.Append(buffer, 0, n);
            else overflow = true;
        }
        if (overflow) throw new UserError("签名组件返回过多数据，无法确认结果，请检查 iPhone。");
        return b.ToString();
    }
    private static async Task DrainProgress(StreamReader reader, IProgress<string>? progress, CancellationToken token)
    {
        string? last = null;
        while (await reader.ReadLineAsync(token) is { } line)
        {
            if (progress is null || line.Length > 4096 || !line.StartsWith('{')) continue;
            try
            {
                using var doc = JsonDocument.Parse(line);
                if (FreeWorkflow.Text(doc.RootElement, "event") != "progress") continue;
                var label = FreeWorkflow.Text(doc.RootElement, "phase")?.ToLowerInvariant() switch
                {
                    "provision" => "正在向 Apple 申请签名资料…",
                    "sign" or "signing" => "正在签名 IPA…",
                    "install" or "installing" or "upload" => "正在安装到 iPhone；请保持解锁和连接…",
                    _ => null
                };
                if (label is not null && label != last) { progress.Report(label); last = label; }
            }
            catch (JsonException) { }
        }
    }
}
