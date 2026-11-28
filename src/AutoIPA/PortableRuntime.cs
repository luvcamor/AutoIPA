using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography;

namespace AutoIPA;

internal static class PortableRuntime
{
    private static readonly Assembly App = typeof(PortableRuntime).Assembly;
    internal const string ProviderVersion = "1.2.17";
    private const string ProviderZip = "AutoIPA.iPASide.zip";
    internal static string FreeRoot => Path.Combine(Store.DefaultPath, "Free");
    internal static bool Bundled => App.GetManifestResourceInfo(ProviderZip) is not null;
    internal static FreeEngine Prepare(string root, IProgress<string>? progress = null)
    {
        if (!Bundled)
            return FreeEngine.Find() ?? throw new UserError("这个开发构建未包含签名引擎，请使用发布版 AutoIPA.exe。");
        var parents = Directory.CreateDirectory(Path.Combine(root, "R")).FullName;
        var target = Path.Combine(parents, "v1217");
        var marker = Path.Combine(target, ".complete");
        var python = Path.Combine(target, "python", "python.exe");
        if (!Ready())
        {
            progress?.Report("首次启动，正在准备内置签名组件…");
            using var gate = Lock(Path.Combine(parents, "extract.lock"));
            if (!Ready())
            {
                var staging = Path.Combine(parents, "s-" + Guid.NewGuid().ToString("N")[..12]);
                Directory.CreateDirectory(staging);
                try
                {
                    using var bytes = App.GetManifestResourceStream(ProviderZip) ?? throw new InvalidDataException();
                    ZipFile.ExtractToDirectory(bytes, staging);
                    if (!File.Exists(Path.Combine(staging, "python", "python.exe")) ||
                        !File.Exists(Path.Combine(staging, "python", "Lib", "site-packages", "ipaside_engine", "__main__.py")))
                        throw new InvalidDataException();
                    File.WriteAllText(Path.Combine(staging, ".complete"), ProviderVersion);
                    if (Directory.Exists(target))
                    {
                        if (File.GetAttributes(target).HasFlag(FileAttributes.ReparsePoint)) throw new UserError("内置组件目录无效，请下载完整的发布版重试。");
                        Directory.Move(target, Path.Combine(parents, "old-" + Guid.NewGuid().ToString("N")));
                    }
                    Directory.Move(staging, target);
                }
                finally { Store.TryRemoveWork(staging); }
            }
        }
        return new("", python, target, Directory.CreateDirectory(Path.Combine(root, "AccountData")).FullName);
        bool Ready() => File.Exists(marker) && File.Exists(python) &&
            File.Exists(Path.Combine(target, "python", "Lib", "site-packages", "ipaside_engine", "__main__.py"));
    }
    internal static string Zsign(string? state = null)
    {
        var nearby = Path.Combine(AppContext.BaseDirectory, "tools", "zsign.exe");
        if (File.Exists(nearby) || !Bundled) return nearby;
        var dir = Directory.CreateDirectory(Path.Combine(state ?? Store.DefaultPath, "zsign-runtime")).FullName;
        var path = Path.Combine(dir, "zsign.exe");
        using var gate = Lock(Path.Combine(dir, "extract.lock"));
        if (File.Exists(path))
        {
            using var old = File.OpenRead(path);
            if (Convert.ToHexString(SHA256.HashData(old)) == Signer.EngineHash) return path;
        }
        using var source = App.GetManifestResourceStream("AutoIPA.zsign.exe") ?? throw new InvalidDataException();
        var stage = Path.Combine(dir, Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var output = new FileStream(stage, FileMode.CreateNew, FileAccess.Write, FileShare.None)) source.CopyTo(output);
            File.Move(stage, path, true);
        }
        finally { Store.TryDelete(stage); }
        return path;
    }
    private static FileStream Lock(string path)
    {
        for (int i = 0; ; i++)
        {
            try { return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
            catch (IOException) when (i < 120) { Thread.Sleep(250); }
            catch (IOException) { throw new UserError("另一个 AutoIPA 正在准备签名组件，请稍等后重试。"); }
        }
    }
}
