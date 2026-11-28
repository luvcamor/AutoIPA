using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace AutoIPA;

internal record ProfileSource(byte[] Content, ApiTemplate? Template = null);
internal record Identity(byte[] Pfx, string Password, ProfileSource[] Profiles);
internal record ApiKey(string Issuer, string Id, string Pem);
internal record Job(string OriginalName, string Input, string Bundle, string Name);
internal record Result(string Input, string Bundle, string File, DateTimeOffset Signed, DateTimeOffset Expiry, DateTimeOffset CertExpiry, string? Fingerprint = null)
{
    internal static string FileFor(string bundle) => bundle.Length <= 220 ? $"{bundle}-signed.ipa" :
        $"{bundle[..160]}-{Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(bundle)))[..20]}-signed.ipa";
}
internal record Status(string Stage, string Message, DateTimeOffset Time);
internal record Settings(Job? Job = null, Result? Result = null, Status? Status = null);

internal sealed class Store(string path)
{
    internal static string DefaultPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AutoIPA");
    internal string Root => path;
    internal string Output => Path.Combine(path, "已签名");
    private string Config => Path.Combine(path, "settings.json");
    internal Settings Read() => Load<Settings>(Config) ?? new();
    internal Identity? ReadIdentity() => Load<Identity>(Path.Combine(path, "identity.dat"), true);
    internal ApiKey? ReadApi() => Load<ApiKey>(Path.Combine(path, "apple-api.dat"), true);
    internal bool HasIdentity => File.Exists(Path.Combine(path, "identity.dat"));
    internal bool HasApi => File.Exists(Path.Combine(path, "apple-api.dat"));
    internal void Write(Settings settings) => Save(Config, settings);
    internal void Write(Identity identity) => Save(Path.Combine(path, "identity.dat"), identity, true);
    internal void Write(ApiKey key) => Save(Path.Combine(path, "apple-api.dat"), key, true);
    internal void ClearApi() => File.Delete(Path.Combine(path, "apple-api.dat"));
    internal string ResolveInput(Job job) => Regex.IsMatch(job.Input, @"\Ainput-[a-f0-9]{32}\.ipa\z") ? Path.Combine(path, job.Input) : throw new UserError("保存的 IPA 路径无效，请重新选择 IPA。");
    internal string ResolveOutput(Result result) => Plist.IsBundle(result.Bundle) && (result.File == Result.FileFor(result.Bundle) || result.File == result.Bundle + ".ipa")
        ? Path.Combine(Output, result.File) : throw new UserError("签名结果路径无效。");
    internal FileStream Lock()
    {
        Directory.CreateDirectory(path);
        try { return new FileStream(Path.Combine(path, "run.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
        catch (IOException) { throw new UserError("另一个签名或后台检查正在运行，请稍后重试。"); }
    }
    private static T? Load<T>(string file, bool secret = false)
    {
        if (!File.Exists(file)) return default;
        var raw = File.ReadAllBytes(file);
        if (!secret) return JsonSerializer.Deserialize<T>(raw);
        byte[]? clear = null;
        try { clear = ProtectedData.Unprotect(raw, null, DataProtectionScope.CurrentUser); return JsonSerializer.Deserialize<T>(clear); }
        catch (CryptographicException) { throw new UserError("无法使用当前 Windows 用户解锁凭据，请重新导入。"); }
        finally { if (clear is not null) CryptographicOperations.ZeroMemory(clear); }
    }
    private static void Save<T>(string file, T data, bool secret = false)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(data);
        var temp = file + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllBytes(temp, secret ? ProtectedData.Protect(bytes, null, DataProtectionScope.CurrentUser) : bytes);
            File.Move(temp, file, overwrite: true);
        }
        finally
        {
            if (secret) CryptographicOperations.ZeroMemory(bytes);
            TryDelete(temp);
        }
    }
    internal static void TryDelete(string file) { try { File.Delete(file); } catch (IOException) { } catch (UnauthorizedAccessException) { } }
    internal void CleanWork()
    {
        var dir = Path.Combine(path, "work");
        if (!Directory.Exists(dir)) return;
        foreach (var sub in Directory.EnumerateDirectories(dir, "run-*"))
            if (Regex.IsMatch(Path.GetFileName(sub), @"\Arun-[a-f0-9]{32}\z")) TryRemoveWork(sub);
        if (Directory.Exists(Output))
            foreach (var f in Directory.EnumerateFiles(Output, ".autoipa-*.part"))
                if (Regex.IsMatch(Path.GetFileName(f), @"\A\.autoipa-[a-f0-9]{32}\.part\z")) TryDelete(f);
    }
    internal static void TryRemoveWork(string dir)
    {
        try { if (Directory.Exists(dir) && !File.GetAttributes(dir).HasFlag(FileAttributes.ReparsePoint)) Directory.Delete(dir, true); }
        catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}

internal sealed class SigningCert : IDisposable
{
    private readonly X509Certificate2Collection all;
    internal X509Certificate2 Leaf { get; }
    internal DateTimeOffset Expiry => new(Leaf.NotAfter);
    internal SigningCert(byte[] pfx, string password, DateTimeOffset now)
    {
        try { all = X509CertificateLoader.LoadPkcs12Collection(pfx, password, X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.Exportable); }
        catch (CryptographicException) { throw new UserError("无法打开 P12。请检查密码，或重新导出包含私钥的 .p12 文件。"); }
        try
        {
            var keys = all.Cast<X509Certificate2>().Where(x => x.HasPrivateKey).ToArray();
            if (keys.Length != 1) throw new UserError("P12 需要包含一张签名证书及其私钥，请重新导出。");
            Leaf = keys[0];
            using var rsa = Leaf.GetRSAPrivateKey();
            using var ec = Leaf.GetECDsaPrivateKey();
            if (rsa is null && ec is null) throw new UserError("P12 中的私钥类型不受支持。");
            if (new DateTimeOffset(Leaf.NotBefore) > now || Expiry <= now)
                throw new UserError("签名证书未生效或已过期。请换用有效的 P12 和匹配的描述文件。");
        }
        catch { Dispose(); throw; }
    }
    internal byte[] ForSigner(string temporaryPassword) => all.ExportPkcs12(Pkcs12ExportPbeParameters.Pbes2Aes256Sha256, temporaryPassword);
    public void Dispose() { foreach (var cert in all) cert.Dispose(); }
}

internal sealed class Signer
{
    internal const string EngineHash = "ABC1087DA5A410C42FDBB8E90049802C2CC6C03FCD0EBB6D5C315B17F6D26A87";
    private readonly string exe = Path.Combine(AppContext.BaseDirectory, "tools", "zsign.exe");
    internal async Task Sign(string input, IpaInfo info, Profile[] profiles, SigningCert cert, string work, string staged)
    {
        Directory.CreateDirectory(work);
        var nestedTemp = Directory.CreateDirectory(Path.Combine(work, "temp")).FullName;
        var expanded = Directory.CreateDirectory(Path.Combine(work, "ipa")).FullName;
        var exe = PortableRuntime.Zsign();
        if (!File.Exists(exe) || !Convert.ToHexString(SHA256.HashData(await File.ReadAllBytesAsync(exe))).Equals(EngineHash, StringComparison.Ordinal))
            throw new UserError("签名引擎缺失或校验失败。请重新解压完整程序，不要只移动 AutoIPA.exe。");
        var key = Path.Combine(work, "key.p12");
        try
        {
            // A separate high-entropy password protects the temporary key even if the app crashes; never pass the user's password.
            var disposablePassword = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
            var process = new ProcessStartInfo(exe) { WorkingDirectory = work, UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardError = true, RedirectStandardOutput = true, StandardOutputEncoding = System.Text.Encoding.UTF8, StandardErrorEncoding = System.Text.Encoding.UTF8 };
            process.Environment["TEMP"] = nestedTemp;
            process.Environment["TMP"] = nestedTemp;
            foreach (var arg in new[] { "-f", "-t", "temp", "-k", "key.p12", "-p", disposablePassword }) process.ArgumentList.Add(arg);
            for (int i = 0; i < profiles.Length; i++)
            {
                var name = $"profile-{i}.mobileprovision";
                await File.WriteAllBytesAsync(Path.Combine(work, name), profiles[i].Bytes);
                process.ArgumentList.Add("-m"); process.ArgumentList.Add(name);
            }
            process.ArgumentList.Add("ipa/" + info.Main.Path);
            // Only a previously path-validated source is ever unpacked; use .NET, not the native ZIP extractor.
            ExtractBounded(input, expanded);
            foreach (var app in info.Bundles)
            {
                var dir = Path.Combine(expanded, app.Path);
                Store.TryDelete(Path.Combine(dir, "embedded.mobileprovision"));
                Store.TryDelete(Path.Combine(dir, "_CodeSignature", "CodeResources"));
            }
            var tmp = cert.ForSigner(disposablePassword);
            try { await File.WriteAllBytesAsync(key, tmp); }
            finally { CryptographicOperations.ZeroMemory(tmp); }
            using var p = Process.Start(process) ?? throw new UserError("无法启动签名引擎。");
            var stdout = Drain(p.StandardOutput); var stderr = Drain(p.StandardError);
            using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(10));
            try { await p.WaitForExitAsync(timeout.Token); }
            catch (OperationCanceledException)
            {
                try { p.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
                await p.WaitForExitAsync();
                throw new UserError("签名超时（10 分钟）。请检查电脑可用空间及 IPA 文件大小后重试。");
            }
            var details = string.Join("\n", await stderr, await stdout).Replace(disposablePassword, "[临时密码]", StringComparison.Ordinal);
            Store.TryDelete(key);
            if (p.ExitCode != 0)
                throw new UserError("签名引擎未能处理这个 IPA。\n" + string.Join("\n", details.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).TakeLast(8)));
            foreach (var app in info.Bundles)
            {
                var dir = Path.Combine(expanded, app.Path);
                var expected = profiles.Single(x => x.Bundle == app.Id);
                var embedded = Path.Combine(dir, "embedded.mobileprovision");
                if (!File.Exists(embedded) || !(await File.ReadAllBytesAsync(embedded)).AsSpan().SequenceEqual(expected.Bytes) ||
                    !File.Exists(Path.Combine(dir, "_CodeSignature", "CodeResources")))
                    throw new UserError($"签名结果未通过检查：{app.Id} 没有写入正确的描述文件或签名资源。");
                using var code = File.OpenRead(Path.Combine(dir, app.Executable));
                MachO.RejectEncrypted(code, requireSignature: true);
            }
            ZipFile.CreateFromDirectory(expanded, staged, CompressionLevel.Fastest, false);
        }
        finally
        {
            Store.TryDelete(key);
            Store.TryRemoveWork(work);
        }
    }
    private static void ExtractBounded(string input, string target)
    {
        using var archive = ZipFile.OpenRead(input);
        var root = target + Path.DirectorySeparatorChar;
        var buffer = new byte[128 * 1024];
        foreach (var entry in archive.Entries)
        {
            var file = Path.GetFullPath(Path.Combine(root, entry.FullName));
            if (!file.StartsWith(root, StringComparison.OrdinalIgnoreCase)) throw new UserError("IPA 包含越界路径，未解包。");
            if (entry.FullName.EndsWith('/')) { Directory.CreateDirectory(file); continue; }
            Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            using var compressed = entry.Open();
            using var output = new FileStream(file, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            long toRead = entry.Length;
            while (toRead > 0)
            {
                int n = compressed.Read(buffer, 0, (int)Math.Min(toRead, buffer.Length));
                if (n <= 0) throw new InvalidDataException();
                output.Write(buffer, 0, n); toRead -= n;
            }
            if (compressed.ReadByte() != -1) throw new UserError("IPA 压缩项的实际大小与声明不符，未继续签名。");
        }
    }
    private static async Task<string> Drain(StreamReader reader)
    {
        char[] buffer = new char[2048]; var tail = new System.Text.StringBuilder();
        for (int n; (n = await reader.ReadAsync(buffer.AsMemory())) > 0;)
        {
            tail.Append(buffer, 0, n);
            if (tail.Length > 3000) tail.Remove(0, tail.Length - 3000);
        }
        return tail.ToString();
    }
}
