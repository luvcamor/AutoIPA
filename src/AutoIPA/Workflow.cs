using System.Security.Principal;
using System.Text.Json;

namespace AutoIPA;

internal sealed class Workflow(Store store, Func<ApiKey, AppleApi>? makeApi = null)
{
    private static readonly TimeSpan Lead = TimeSpan.FromDays(7);
    private AppleApi MakeApi(ApiKey key) => makeApi?.Invoke(key) ?? new AppleApi(key);
    internal void ImportIpa(string source)
    {
        using var gate = store.Lock();
        if (!string.Equals(Path.GetExtension(source), ".ipa", StringComparison.OrdinalIgnoreCase)) throw new UserError("请选择 .ipa 文件。");
        var selected = Path.GetFullPath(source);
        if (selected.StartsWith(store.Output + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            throw new UserError("请从原始位置选择 IPA，不要直接把 AutoIPA 已签名的成品作为输入。");
        var old = store.Read();
        var name = $"input-{Guid.NewGuid():N}.ipa";
        var dest = Path.Combine(store.Root, name);
        try
        {
            File.Copy(source, dest, false);
            var info = IpaInfo.Read(dest);
            store.Write(old with { Job = new(Path.GetFileName(source), name, info.Main.Id, info.Main.Name), Status = null });
        }
        catch { Store.TryDelete(dest); throw; }
        if (old.Job is not null) Store.TryDelete(store.ResolveInput(old.Job));
    }
    internal void ImportCredentials(string pfx, string password, string[] documents)
    {
        using var gate = store.Lock();
        var now = DateTimeOffset.UtcNow;
        var bytes = ReadBounded(pfx, 6_000_000);
        using var cert = new SigningCert(bytes, password, now);
        var profiles = ReadProfiles(documents);
        if (profiles.Any(x => !x.HasCertificate(cert.Leaf))) throw new UserError("至少一个描述文件未关联这张 P12 证书。请在 Apple Developer 检查证书选择。");
        var state = store.Read();
        if (state.Job is not null) Match(IpaInfo.Read(store.ResolveInput(state.Job)), profiles);
        // A changed signing identity requires recapturing the API relationships on the next renewal or setup.
        store.Write(new Identity(bytes, password, profiles.Select(x => new ProfileSource(x.Bytes)).ToArray()));
        store.Write(state with { Status = null });
    }
    internal void ReplaceProfiles(string[] documents)
    {
        using var gate = store.Lock();
        var identity = store.ReadIdentity() ?? throw new UserError("请先导入 P12 签名证书。");
        using var cert = new SigningCert(identity.Pfx, identity.Password, DateTimeOffset.UtcNow);
        var profiles = ReadProfiles(documents);
        if (profiles.Any(x => !x.HasCertificate(cert.Leaf))) throw new UserError("新描述文件与现有 P12 不匹配。请重新导入证书和描述文件。");
        var state = store.Read();
        if (state.Job is not null) Match(IpaInfo.Read(store.ResolveInput(state.Job)), profiles);
        store.Write(identity with { Profiles = profiles.Select(x => new ProfileSource(x.Bytes)).ToArray() });
        store.Write(state with { Status = null });
    }
    private static Profile[] ReadProfiles(string[] documents)
    {
        if (documents.Length is 0 or > 33) throw new UserError("请选择应用及其扩展对应的 .mobileprovision 文件（1–33 个）。");
        var profiles = documents.Select(x => Profile.Parse(ReadBounded(x, 8_000_000))).ToArray();
        if (profiles.Select(x => x.Bundle).Distinct().Count() != profiles.Length)
            throw new UserError("每个 Bundle ID 只需选择一个描述文件。请去掉重复项。");
        return profiles;
    }
    internal async Task ConfigureApi(string issuer, string keyId, string pemFile)
    {
        using var gate = store.Lock();
        var identity = store.ReadIdentity() ?? throw new UserError("请先导入 P12 和描述文件，再配置自动续签。");
        using var cert = new SigningCert(identity.Pfx, identity.Password, DateTimeOffset.UtcNow);
        var key = new ApiKey(issuer.Trim(), keyId.Trim().ToUpperInvariant(), System.Text.Encoding.UTF8.GetString(ReadBounded(pemFile, 32_000)).Trim('\uFEFF'));
        using var api = MakeApi(key);
        var sources = new List<ProfileSource>();
        foreach (var source in identity.Profiles)
        {
            var profile = Profile.Parse(source.Content);
            sources.Add(source with { Template = await api.Locate(profile, cert.Leaf) });
        }
        store.Write(key);
        store.Write(identity with { Profiles = sources.ToArray() });
    }
    internal void ClearApi()
    {
        using var gate = store.Lock();
        store.ClearApi();
        if (store.ReadIdentity() is { } identity)
            store.Write(identity with { Profiles = identity.Profiles.Select(x => x with { Template = null }).ToArray() });
    }
    internal async Task Run(bool automatic, IProgress<string>? progress = null)
    {
        using var gate = store.Lock();
        store.CleanWork();
        var cfg = store.Read();
        if (automatic && (!store.HasApi || !store.HasIdentity || cfg.Job is null || cfg.Result?.Input != cfg.Job.Input)) return;
        try
        {
            var now = DateTimeOffset.UtcNow;
            var job = cfg.Job ?? throw new UserError("请先选择要签名的 IPA。");
            var identity = store.ReadIdentity() ?? throw new UserError("请先导入 P12 和描述文件。");
            using var cert = new SigningCert(identity.Pfx, identity.Password, now);
            var input = store.ResolveInput(job);
            var info = IpaInfo.Read(input);
            if (info.Main.Id != job.Bundle) throw new UserError("已保存的 IPA 发生变化，请重新选择原文件。");
            var sources = identity.Profiles.ToDictionary(s => Profile.Parse(s.Content).Bundle, s => s);
            var profiles = Match(info, sources.Values.Select(s => Profile.Parse(s.Content)).ToArray());
            if (profiles.Any(p => !p.HasCertificate(cert.Leaf))) throw new UserError("签名证书与描述文件不匹配。请重新导入资料。");
            var key = store.ReadApi();
            var warning = "";
            if (key is not null && profiles.Any(x => x.Expiry <= now + Lead && x.Expiry < cert.Expiry))
            {
                using var api = MakeApi(key);
                for (int i = 0; i < profiles.Length; i++)
                {
                    var old = profiles[i];
                    if (old.Expiry > now + Lead || old.Expiry >= cert.Expiry) continue;
                    progress?.Report($"正在向 Apple 申请新描述文件：{old.Bundle}");
                    var source = sources[old.Bundle];
                    try
                    {
                        var template = source.Template ?? await api.Locate(old, cert.Leaf);
                        if (source.Template is null)
                        {
                            sources[old.Bundle] = source with { Template = template };
                            store.Write(identity with { Profiles = sources.Values.ToArray() });
                        }
                        var fresh = await api.Renew(old, template, cert.Leaf, now);
                        profiles[i] = fresh;
                        sources[old.Bundle] = new(fresh.Bytes, template);
                        store.Write(identity with { Profiles = sources.Values.ToArray() });
                    }
                    catch (UserError e) when (!automatic && old.Expiry > now) { warning = "自动续签未成功，已用当前描述文件出包。" + e.Message; }
                }
            }
            if (profiles.Any(x => x.Expiry <= DateTimeOffset.UtcNow))
                throw new UserError("描述文件已过期。请导入 Apple 生成的新描述文件，或检查自动续签设置后重试。");
            var expiry = profiles.Select(x => x.Expiry).Append(cert.Expiry).Min();
            var fingerprint = string.Join(":", profiles.Select(x => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(x.Bytes))).Append(cert.Leaf.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256)));
            var result = new Result(job.Input, job.Bundle, Result.FileFor(job.Bundle), now, expiry, cert.Expiry, fingerprint);
            var final = store.ResolveOutput(result);
            if (automatic && cfg.Result is { } last && last.Input == job.Input && last.Expiry == expiry && last.Fingerprint == fingerprint && File.Exists(final))
            {
                var message = expiry <= now + Lead && cert.Expiry == expiry ? "证书即将到期；请更换 P12 和与之匹配的描述文件。" : "目前无须续签。";
                store.Write(cfg with { Status = new("checked", message, now) });
                return;
            }
            progress?.Report("正在签名并生成新 IPA，请稍候…");
            Directory.CreateDirectory(store.Output);
            var staged = Path.Combine(store.Output, $".autoipa-{Guid.NewGuid():N}.part");
            var work = Path.Combine(store.Root, "work", $"run-{Guid.NewGuid():N}");
            try
            {
                await new Signer().Sign(input, info, profiles, cert, work, staged);
                if (expiry <= DateTimeOffset.UtcNow) throw new UserError("签名资料在处理期间到期，请更换后重试。");
                File.Move(staged, final, overwrite: true);
            }
            finally { Store.TryDelete(staged); }
            store.Write(cfg with { Result = result with { Signed = DateTimeOffset.UtcNow },
                Status = new("signed", string.IsNullOrEmpty(warning) ? "已生成新 IPA。请将它安装到 iPhone，电脑上的签名不会更新已安装的应用。" : warning, now) });
        }
        catch (Exception error)
        {
            var message = Explain(error);
            store.Write(cfg with { Status = new("error", message, DateTimeOffset.UtcNow) });
            throw new UserError(message);
        }
    }
    private static Profile[] Match(IpaInfo info, Profile[] profiles)
    {
        var matched = info.Bundles.Select(app => profiles.FirstOrDefault(p => p.Bundle == app.Id) ??
            throw new UserError($"缺少 {app.Id} 的描述文件。含扩展的 IPA 需要为主应用及每个扩展导入各自的描述文件。" )).ToArray();
        var main = matched[0];
        if (matched.Any(x => x.Team != main.Team || x.Development != main.Development || !main.Devices.All(x.Devices.Contains)))
            throw new UserError("主应用与所有扩展必须属于同一团队和签名类型，且覆盖主应用的全部设备。");
        if (matched.SelectMany((x, i) => matched.Skip(i + 1).Select(y => (x.Bundle, Other: y.Bundle)))
            .Any(x => x.Bundle.EndsWith(x.Other, StringComparison.Ordinal) || x.Other.EndsWith(x.Bundle, StringComparison.Ordinal)))
            throw new UserError("此 IPA 的 Bundle ID 存在末尾重叠，签名引擎无法可靠匹配扩展描述文件。");
        return matched;
    }
    private static byte[] ReadBounded(string file, int max)
    {
        using var stream = File.OpenRead(file);
        if (stream.Length <= 0 || stream.Length > max) throw new UserError("所选凭据文件大小异常。");
        var data = new byte[(int)stream.Length]; stream.ReadExactly(data); return data;
    }
    internal static string Explain(Exception error) => error switch
    {
        UserError => error.Message,
        UnauthorizedAccessException => "无法访问文件。请检查当前用户权限，并确认 IPA 没有被其他程序占用。",
        FileNotFoundException => "找不到所选文件。请重新选择 IPA 或签名资料。",
        InvalidDataException => "文件结构无效，无法完成签名。请尝试重新导出原始 IPA 或描述文件。",
        IOException => "文件读取或写入失败。请检查磁盘空间、文件路径和占用情况。",
        JsonException or KeyNotFoundException or InvalidOperationException => "无法读取保存的数据或 Apple 响应。请检查设置或重新导入签名资料。",
        _ => "操作未完成。请重新打开 AutoIPA 后重试。错误类型：" + error.GetType().Name
    };
}

internal static class WindowsSchedule
{
    private const int CreateOrUpdate = 6, InteractiveToken = 3;
    internal static bool Enabled(string? testName = null, bool free = false)
    {
        try { var (folder, name, _) = Open(testName, free); return folder.GetTask(name).Enabled; }
        catch { return false; }
    }
    internal static void Set(bool enabled, string? testName = null, string? testExe = null, bool free = false)
    {
        try
        {
            var (folder, name, service) = Open(testName, free);
            if (!enabled)
            {
                try { folder.DeleteTask(name, 0); }
                catch (System.Runtime.InteropServices.COMException e) when ((uint)e.HResult == 0x80070002) { }
                return;
            }
            using var identity = WindowsIdentity.GetCurrent();
            var account = identity.Name;
            var exe = testExe ?? Environment.ProcessPath ?? throw new UserError("无法确定 AutoIPA 的位置。");
            if (!Path.GetExtension(exe).Equals(".exe", StringComparison.OrdinalIgnoreCase) || Path.GetFileName(exe).Equals("dotnet.exe", StringComparison.OrdinalIgnoreCase))
                throw new UserError("请双击 AutoIPA.exe 打开程序，再开启后台检查。");
            dynamic task = service.NewTask(0);
            task.RegistrationInfo.Description = "AutoIPA：当前用户登录或每日检查 IPA 描述文件是否需要续签。";
            task.Principal.UserId = account; task.Principal.LogonType = InteractiveToken; task.Principal.RunLevel = 0;
            task.Settings.StartWhenAvailable = true; task.Settings.DisallowStartIfOnBatteries = false;
            task.Settings.StopIfGoingOnBatteries = false; task.Settings.MultipleInstances = 2;
            task.Settings.ExecutionTimeLimit = "PT1H";
            dynamic logon = task.Triggers.Create(9); logon.UserId = account; logon.Delay = "PT30S";
            dynamic daily = task.Triggers.Create(2); daily.StartBoundary = DateTime.Today.AddHours(12).ToString("yyyy-MM-dd'T'HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture); daily.DaysInterval = 1;
            dynamic action = task.Actions.Create(0); action.Path = exe; action.Arguments = free ? "--free-renew" : "--renew"; action.WorkingDirectory = Path.GetDirectoryName(exe);
            folder.RegisterTaskDefinition(name, task, CreateOrUpdate, account, null, InteractiveToken, null);
        }
        catch (Exception e) when (e is not UserError)
        { throw new UserError("无法设置 Windows 后台任务。请确认任务计划程序服务已启动，或由管理员检查本机策略。你仍可手动点“签名 / 续签”。"); }
    }
    private static (dynamic Folder, string Name, dynamic Service) Open(string? testName, bool free)
    {
        var type = Type.GetTypeFromProgID("Schedule.Service", throwOnError: true)!;
        dynamic service = Activator.CreateInstance(type)!; service.Connect();
        using var user = WindowsIdentity.GetCurrent();
        var name = (free ? "AutoIPA-Free-Renew-" : "AutoIPA-Renew-") + user.User!.Value;
        return (service.GetFolder("\\"), testName ?? name, service);
    }
}
