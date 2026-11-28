using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace AutoIPA;

internal record FreeInstall(string Title, string Bundle, string Device, string CachedIpa, DateTimeOffset? ExpiresAt);
internal sealed class FreeWorkflow(string root, IFreeCommands cli)
{
    private static readonly Regex Serial = new(@"\A[A-Fa-f0-9-]{8,64}\z");
    private string State => Path.Combine(root, "free-install.json");
    private string Source => Path.Combine(root, "FreeSources");
    internal static string SignedFolder(string root) => Path.Combine(root, "FreeSigned");
    internal static FreeInstall? ReadLast(string root)
    {
        var file = Path.Combine(root, "free-install.json");
        try { return File.Exists(file) ? JsonSerializer.Deserialize<FreeInstall>(File.ReadAllBytes(file)) : null; }
        catch (IOException) { return null; }
        catch (JsonException) { return null; }
    }
    private FileStream Lock()
    {
        Directory.CreateDirectory(root);
        try { return new FileStream(Path.Combine(root, "free.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
        catch (IOException) { throw new UserError("另一个 AutoIPA 免费签名窗口正在处理操作，请稍后重试。"); }
    }
    private void Save(FreeInstall item)
    {
        var temp = State + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try { File.WriteAllBytes(temp, JsonSerializer.SerializeToUtf8Bytes(item)); File.Move(temp, State, true); }
        finally { Store.TryDelete(temp); }
    }
    internal async Task<FreeInstall> Install(string input, IProgress<string>? progress = null)
    {
        using var gate = Lock();
        if (!string.Equals(Path.GetExtension(input), ".ipa", StringComparison.OrdinalIgnoreCase) || !File.Exists(input)) throw new UserError("找不到原始 IPA。请重新选择文件。");
        progress?.Report("正在检查 Apple 账号和 USB 连接…");
        var id = await CheckReady();
        progress?.Report("正在检查 IPA 并保留续签所需的副本…");
        var (copy, meta) = Cache(input);
        progress?.Report("正在签名并安装，请保持 iPhone 解锁和连接…");
        var output = Directory.CreateDirectory(SignedFolder(root)).FullName;
        var result = await cli.Call(["sideload", copy, "--udid", id, "--connection", "usb", "--remove-extensions", "--keep-signed", "--signed-dir", output], progress);
        var bundle = Text(result, "bundle_id");
        if (Text(result, "status") != "installed" || bundle is null || !Plist.IsBundle(bundle) ||
            !string.Equals(Text(result, "udid"), id, StringComparison.OrdinalIgnoreCase))
            throw new UserError("未能确认安装结果。请查看 iPhone，确认后再重试。");
        var last = new FreeInstall(meta.Main.Name, bundle, id, copy, Expiry(result));
        Save(last);
        return last;
    }
    internal async Task<FreeInstall> Refresh(IProgress<string>? progress = null, bool onlyIfDue = false)
    {
        using var gate = Lock();
        var last = ReadLast(root) ?? throw new UserError("请先成功签名并安装一次。");
        if (!Plist.IsBundle(last.Bundle) || !Serial.IsMatch(last.Device) || !IsCached(last.CachedIpa))
            throw new UserError("找不到以前的续签资料。请选择原始 IPA，重新点“签名并安装”。");
        if (onlyIfDue && last.ExpiresAt > DateTimeOffset.UtcNow.AddDays(2)) return last;
        progress?.Report("正在核对上次安装的 iPhone 和续签记录…");
        var id = await CheckReady();
        if (!string.Equals(id, last.Device, StringComparison.OrdinalIgnoreCase))
            throw new UserError("这不是上次安装的 iPhone。请通过 USB 接回原设备；新设备请点击“签名并安装”。");
        var installed = await cli.Call(["installs"]);
        if (!MatchesRecord(last, installed, out var currentExpiry))
            throw new UserError("续签记录已更改。请重新选择原始 IPA 并签名安装。");
        if (onlyIfDue && currentExpiry > DateTimeOffset.UtcNow.AddDays(2))
        { var confirmed = last with { ExpiresAt = currentExpiry }; Save(confirmed); return confirmed; }
        progress?.Report("正在续签并覆盖安装，请保持 iPhone 解锁和连接…");
        IpaInfo.Read(last.CachedIpa);
        var output = Directory.CreateDirectory(SignedFolder(root)).FullName;
        var reply = await cli.Call(["refresh", "--bundle-id", last.Bundle, "--connection", "usb", "--keep-signed", "--signed-dir", output], progress);
        var updated = last with { ExpiresAt = ParseRefresh(reply, last.Bundle) };
        Save(updated);
        return updated;
    }
    internal async Task<FreeInstall?> ReadLive()
    {
        var last = ReadLast(root);
        if (last is null) return null;
        return MatchesRecord(last, await cli.Call(["installs"]), out var expiry) ? last with { ExpiresAt = expiry } : null;
    }
    private async Task<string> CheckReady()
    {
        var status = await cli.Call(["login", "--status"]);
        if (status.ValueKind != JsonValueKind.Object || !status.TryGetProperty("authenticated", out var auth) || auth.ValueKind != JsonValueKind.True)
            throw new FreeLoginRequired();
        if (cli is FreeCommands) await FreeCommands.RequireUsbService();
        var entries = await cli.Call(["devices"]);
        if (entries.ValueKind != JsonValueKind.Array) throw new UserError("无法读取 iPhone 连接状态。请检查 Windows 的 Apple USB 服务。");
        var ids = entries.EnumerateArray().Where(x => string.Equals(Text(x, "connection_type"), "usb", StringComparison.OrdinalIgnoreCase))
            .Select(x => Text(x, "serial")).OfType<string>().Where(x => Serial.IsMatch(x)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        return ids.Length switch
        {
            0 => throw new UserError("没找到 USB iPhone。请安装 Apple Devices，接上数据线，解锁并在 iPhone 上点“信任”。"),
            1 => ids[0],
            _ => throw new UserError("连接了多台 iPhone。请只保留要安装的那台，再重试。")
        };
    }
    private bool IsCached(string path) => !string.IsNullOrWhiteSpace(path) && Path.IsPathFullyQualified(path) &&
        string.Equals(Path.GetDirectoryName(Path.GetFullPath(path)), Path.GetFullPath(Source), StringComparison.OrdinalIgnoreCase) &&
        Regex.IsMatch(Path.GetFileName(path), @"\A[a-f0-9]{64}\.ipa\z") && File.Exists(path);
    private (string Copy, IpaInfo Meta) Cache(string input)
    {
        Directory.CreateDirectory(Source);
        var temp = Path.Combine(Source, Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var file = File.OpenRead(input))
            {
                if (file.Length is <= 0 or > 8L * 1024 * 1024 * 1024) throw new UserError("IPA 大小异常，或超过 8 GB。");
                using var to = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                file.CopyTo(to);
            }
            var meta = IpaInfo.Read(temp);
            byte[] hash;
            using (var file = File.OpenRead(temp)) hash = SHA256.HashData(file);
            var final = Path.Combine(Source, Convert.ToHexString(hash).ToLowerInvariant() + ".ipa");
            if (!File.Exists(final)) File.Move(temp, final);
            return (final, meta);
        }
        finally { Store.TryDelete(temp); }
    }
    internal static DateTimeOffset? ParseRefresh(JsonElement reply, string bundle)
    {
        if (reply.ValueKind == JsonValueKind.Object && reply.TryGetProperty("refreshed", out var results) && results.ValueKind == JsonValueKind.Array)
            foreach (var item in results.EnumerateArray())
                if (Text(item, "bundle_id") == bundle)
                {
                    if (Text(item, "status") != "installed") throw ProviderFailure(Text(item, "error"));
                    return Expiry(item);
                }
        throw new UserError("没能确认这次续签。请检查 iPhone 上的应用，必要时再重试。");
    }
    private static bool MatchesRecord(FreeInstall last, JsonElement records, out DateTimeOffset? expiry)
    {
        expiry = null;
        if (records.ValueKind != JsonValueKind.Array) return false;
        foreach (var row in records.EnumerateArray())
        {
            if (Text(row, "bundle_id") == last.Bundle && string.Equals(Text(row, "udid"), last.Device, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(Text(row, "source_ipa"), last.CachedIpa, StringComparison.OrdinalIgnoreCase))
            { expiry = Expiry(row); return true; }
        }
        return false;
    }
    private static DateTimeOffset? Expiry(JsonElement e) =>
        DateTimeOffset.TryParse(Text(e, "expires_at"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var expiry) ? expiry : null;
    internal static string? Text(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var text) && text.ValueKind == JsonValueKind.String ? text.GetString() : null;
    internal static UserError ProviderFailure(string? error)
    {
        var t = error?.ToLowerInvariant() ?? "";
        if (t.Contains("developer mode")) return new("iPhone 需要开启开发者模式。请按设备提示完成设置后重试。");
        if (t.Contains("0xe8008018") || t.Contains("certificate") && (t.Contains("revoked") || t.Contains("expired")))
            return new("Apple 没有接受签名证书。请从“更多选项”重新登录 Apple 账号，再重试。");
        if (t.Contains("authenticate") || t.Contains("session") || t.Contains("sign in") || t.Contains("2fa") || t.Contains("verification code") || t.Contains("anisette"))
            return new FreeLoginRequired();
        if (t.Contains("slot") || t.Contains("maximum") || t.Contains("quota") || t.Contains("limit"))
            return new("可能已达到免费账号或设备的侧载配额。请检查 iPhone 上是否已安装 3 个免费签名应用。");
        if (t.Contains("no device") || t.Contains("trust") || t.Contains("lockdown") || t.Contains("usbmux"))
            return new("无法连接或信任 iPhone。请确认 Apple Devices 已安装，保持 USB 连接、解锁 iPhone 并信任电脑。");
        if (t.Contains("encrypt")) return new("这个 IPA 含加密程序，不能直接签名。请使用你有权分发的未加密 IPA。");
        return new("没有完成签名或安装。请确认 IPA 兼容、iPhone 已信任电脑且 Apple 账号可用，然后重试。");
    }
}
