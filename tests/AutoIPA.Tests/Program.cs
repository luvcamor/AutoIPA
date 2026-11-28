using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using AutoIPA;

if (args is ["-E", "-u", "-X", "utf8", "-m", "ipaside_engine", var stub, "--json"])
{
    Console.OutputEncoding = Encoding.UTF8;
    Console.Error.WriteLine("{\"event\":\"progress\",\"phase\":\"sign\"}");
    if (stub == "version") { Console.WriteLine("{\"version\":\"1.2.17-测试\"}"); return 0; }
    Console.WriteLine("{\"status\":\"error\",\"error\":\"Could not authenticate\"}");
    return 1;
}
if (args is ["-E", "-u", "-X", "utf8", "-m", "ipaside_engine", "serve"])
{
    Console.OutputEncoding = Encoding.UTF8;
    Console.WriteLine("{\"type\":\"ready\",\"version\":\"1.2.17\"}");
    using var line = JsonDocument.Parse(Console.ReadLine()!);
    var req = line.RootElement;
    var requestArgs = req.GetProperty("args").EnumerateArray().Select(x => x.GetString()).ToArray();
    var password = req.GetProperty("env").GetProperty("IPASIDE_APPLE_PASSWORD").GetString();
    if (password != "test-password-测试" || Environment.GetEnvironmentVariable("IPASIDE_APPLE_PASSWORD") == password)
        throw new InvalidDataException("Password must travel only inside the request pipe");
    var state = requestArgs.Contains("--code") ? "authenticated" : "2fa_required";
    Console.WriteLine(JsonSerializer.Serialize(new { id = 1, type = "result", ok = true, data = new { status = state } }));
    return 0;
}
if (args is ["--check-ipa", var ipaPath])
{
    try
    {
        var info = IpaInfo.Read(ipaPath);
        Console.WriteLine($"{info.Main.Name} | {info.Main.Id} | {info.Bundles.Length - 1} extension(s)");
        return 0;
    }
    catch (Exception error) { Console.Error.WriteLine(Workflow.Explain(error)); return 1; }
}
if (args is ["--free-cli-smoke", var provider])
{
    try
    {
        var commands = new FreeCommands(new FreeEngine(Path.Combine(provider, "iPASide.exe"), Path.Combine(provider, "engine", "python", "python.exe"), provider));
        var version = await commands.Call(["version"]);
        var records = await commands.Call(["installs"]);
        Check(FreeWorkflow.Text(version, "version") is not null && records.ValueKind == JsonValueKind.Array, "real flat CLI argument and JSON smoke");
        Console.WriteLine("iPASide actual CLI version/installs smoke passed (no Apple login, network or device requested).");
        return 0;
    }
    catch (Exception error) { Console.Error.WriteLine(error); return 1; }
}
var root = Path.Combine(Path.GetTempPath(), $"AutoIPA-test-{Guid.NewGuid():N}");
Directory.CreateDirectory(root);
try
{
    const string id = "com.example.autoipa";
    const string ext = id + ".widget";
    string[] devices = ["00000000-0000000000000000"];
    var now = DateTimeOffset.UtcNow;
    const string password = "fixture-only-示例";
    using var issuerKey = RSA.Create(2048);
    using var leafKey = RSA.Create(2048);
    var caRequest = new CertificateRequest("CN=AutoIPA Offline Test Root", issuerKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
    caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
    using var issuer = caRequest.CreateSelfSigned(now.AddDays(-120), now.AddDays(360));
    var req = new CertificateRequest("CN=AutoIPA Offline Test Only, OU=TESTTEAM01", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
    using var rawLeaf = req.Create(issuer, now.AddDays(-100), now.AddDays(120), RandomNumberGenerator.GetBytes(12));
    using var leaf = rawLeaf.CopyWithPrivateKey(leafKey);
    using var publicIssuer = X509CertificateLoader.LoadCertificate(issuer.RawData);
    var p12 = FileAt("测试证书.p12", new X509Certificate2Collection { leaf, publicIssuer }.Export(X509ContentType.Pfx, password)!);
    var original = Path.Combine(root, "输入.ipa");
    MakeIpa(original, id, ext);
    var ipa = IpaInfo.Read(original);
    Check(ipa.Main.Id == id && ipa.Main.Name == "离线测试" && ipa.Bundles.Select(x => x.Id).Contains(ext), "XML/binary IPA metadata and extension");
    var sample = new RecordingProgress();
    var testExe = Environment.ProcessPath!;
    var protocol = new FreeCommands(new FreeEngine(testExe, testExe, AppContext.BaseDirectory));
    var cliVersion = await protocol.Call(["version"], sample);
    Check(FreeWorkflow.Text(cliVersion, "version") == "1.2.17-测试" && sample.Messages.Single().Contains("签名"), "process args, UTF-8 JSON stdout and JSON progress on stderr");
    await ExpectErrorAsync(async () => { await protocol.Call(["error"]); }, "请登录普通 Apple 账号");
    Check(!await protocol.Login("test@example.test", "test-password-测试", null), "native free login prompts for 2FA");
    Check(await protocol.Login("test@example.test", "test-password-测试", "123456"), "native free login submits code via anonymous pipe");
    var simulated = new SimulatedFree();
    var freeRoot = Path.Combine(root, "free");
    var free = new FreeWorkflow(freeRoot, simulated);
    await ExpectErrorAsync(async () => { await free.Install(original); }, "登录普通 Apple 账号");
    simulated.Authenticated = true;
    simulated.WifiOnly = true;
    await ExpectErrorAsync(async () => { await free.Install(original); }, "没找到 USB iPhone");
    simulated.WifiOnly = false;
    simulated.WrongDevice = false;
    var freeInstall = await free.Install(original);
    Check(freeInstall.Title == "离线测试" && File.Exists(freeInstall.CachedIpa) && freeInstall.ExpiresAt < now, "free flow caches original and parses actual device expiry");
    Check(simulated.Exported && (await free.ReadLive()) is not null, "free export flags and live refresh record");
    simulated.WrongDevice = true;
    await ExpectErrorAsync(async () => { await free.Refresh(); }, "这不是上次安装");
    simulated.WrongDevice = false;
    simulated.RecordChanged = true;
    await ExpectErrorAsync(async () => { await free.Refresh(); }, "续签记录已更改");
    simulated.RecordChanged = false;
    simulated.FailRefresh = true;
    await ExpectErrorAsync(async () => { await free.Refresh(); }, "无法连接或信任");
    Check(FreeWorkflow.ReadLast(freeRoot)?.ExpiresAt == freeInstall.ExpiresAt, "per-app error cannot overwrite a valid free install record");
    simulated.FailRefresh = false;
    Check((await free.Refresh(onlyIfDue: true)).ExpiresAt > now.AddDays(5), "manual free renewal confirms success after expiration without Developer Program credentials");
    byte[] originalHash = SHA256.HashData(File.ReadAllBytes(original));
    var unsafeIpa = Path.Combine(root, "unsafe.ipa");
    MakeIpa(unsafeIpa, id, null, "../outside");
    ExpectError(() => IpaInfo.Read(unsafeIpa), "不安全");
    var windowsAlias = Path.Combine(root, "alias.ipa");
    MakeIpa(windowsAlias, id, null, "Payload/CON.txt");
    ExpectError(() => IpaInfo.Read(windowsAlias), "不安全");
    var encrypted = Path.Combine(root, "encrypted.ipa");
    MakeIpa(encrypted, id, null, encrypted: true);
    ExpectError(() => IpaInfo.Read(encrypted), "App Store 加密");
    var future = ProfileData(id, now.AddDays(15), leaf, devices);
    var futureExt = ProfileData(ext, now.AddDays(15), leaf, devices);
    var expired = ProfileData(id, now.AddDays(-1), leaf, devices);
    var fresh = ProfileData(id, now.AddDays(80), leaf, devices);
    var freshMain = Profile.Parse(fresh);
    var expiredMain = Profile.Parse(expired);
    var provision = FileAt("主.mobileprovision", future);
    var extension = FileAt("扩展.mobileprovision", futureExt);
    var expiredFile = FileAt("过期.mobileprovision", expired);
    try { Profile.Parse([1, 2, 3]); throw new Exception("accepted malformed profile"); } catch (UserError) { }
    var storagePath = Directory.CreateDirectory(Path.Combine(root, "用户工作区")).FullName;
    var store = new Store(storagePath);
    string issuerId = Guid.NewGuid().ToString();
    using var apiKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    var pem = FileAt("测试密钥.p8", Encoding.ASCII.GetBytes(apiKey.ExportPkcs8PrivateKeyPem()));
    var server = new FakeApple(apiKey, expiredMain.Uuid, fresh, leaf.RawData, devices[0], issuerId) { ExtensionUuid = Profile.Parse(futureExt).Uuid.ToString() };
    var flow = new Workflow(store, key => new AppleApi(key, server));
    flow.ImportIpa(original);
    ExpectError(() => flow.ImportCredentials(p12, "wrong", [provision, extension]), "密码");
    ExpectError(() => flow.ImportCredentials(p12, password, [provision]), ext);
    flow.ImportCredentials(p12, password, [provision, extension]);
    var protectedIdentity = File.ReadAllBytes(Path.Combine(store.Root, "identity.dat"));
    Check(!protectedIdentity.AsSpan().ContainsSequence(Encoding.UTF8.GetBytes("fixture-only")) && store.ReadIdentity()!.Password == password, "DPAPI current-user round trip");
    await flow.Run(false);
    var first = store.Read().Result!;
    Check(first.Expiry < now.AddDays(16) && first.Expiry > now.AddDays(14), "effective expiry");
    var output = store.ResolveOutput(first);
    Verify(output, future, futureExt, leaf);
    ExpectError(() => flow.ImportIpa(output), "成品作为输入");
    Check(SHA256.HashData(File.ReadAllBytes(original)).SequenceEqual(originalHash), "original IPA unchanged");
    var firstHash = SHA256.HashData(File.ReadAllBytes(output));
    flow.ReplaceProfiles([expiredFile, extension]);
    await ExpectErrorAsync(() => flow.Run(false), "描述文件已过期");
    Check(SHA256.HashData(File.ReadAllBytes(output)).SequenceEqual(firstHash), "previous package survives a failed signing attempt");
    await flow.ConfigureApi(issuerId, "ABCD123456", pem);
    Check(store.ReadIdentity()!.Profiles.All(x => x.Template is not null), "Apple template cached for future expiration");
    await flow.Run(true);
    Check(server.PostCount == 1 && server.CertSessionVerified, "Apple renewal issued one authenticated POST");
    // Only the expired main file was replaced; the extension is still the validity bottleneck.
    Verify(output, fresh, futureExt, leaf);
    await flow.Run(true);
    Check(server.PostCount == 1 && store.Read().Status!.Stage == "checked", "repeated background checks do not duplicate issuance or sign unnecessarily");
    Check(Profile.Parse(store.ReadIdentity()!.Profiles.First().Content).Uuid == freshMain.Uuid && store.HasApi, "renewed profile retained");
    flow.ClearApi();
    Check(!store.HasApi && store.ReadIdentity()!.Profiles.All(x => x.Template is null), "Apple key and template removed");
    Check(!Directory.EnumerateFiles(Path.Combine(store.Root, "work"), "key.p12", SearchOption.AllDirectories).Any(), "temporary private keys cleaned up");
    Console.WriteLine("All integration checks passed (free signing + expired renewal with simulated iPASide, offline native zsign and mock paid Apple API).");
    if (args is ["--schedule-smoke", var exe])
    {
        var freeTask = "AutoIPA-Test-Free-" + Guid.NewGuid().ToString("N");
        try { WindowsSchedule.Set(true, freeTask, exe, free: true); Check(WindowsSchedule.Enabled(freeTask, free: true), "free Task Scheduler registration"); }
        finally { WindowsSchedule.Set(false, freeTask, exe, free: true); }
        Check(!WindowsSchedule.Enabled(freeTask, free: true), "free Task Scheduler cleanup");
        var task = "AutoIPA-Test-" + Guid.NewGuid().ToString("N");
        try { WindowsSchedule.Set(true, task, exe); Check(WindowsSchedule.Enabled(task), "Windows Task Scheduler registration"); }
        finally { WindowsSchedule.Set(false, task, exe); }
        Check(!WindowsSchedule.Enabled(task), "Windows Task Scheduler cleanup");
        Console.WriteLine("Windows Task Scheduler registration and cleanup passed.");
    }
    string FileAt(string name, byte[] b) { var f = Path.Combine(root, name); File.WriteAllBytes(f, b); return f; }
}
catch (Exception e) { Console.Error.WriteLine(e); return 1; }
finally { Directory.Delete(root, true); }
return 0;

static void Check(bool pass, string name) { if (!pass) throw new Exception("Check failed: " + name); }
static void ExpectError(Action call, string text)
{ try { call(); } catch (UserError e) when (e.Message.Contains(text, StringComparison.Ordinal)) { return; } throw new Exception("Expected user error: " + text); }
static async Task ExpectErrorAsync(Func<Task> call, string text)
{ try { await call(); } catch (UserError e) when (e.Message.Contains(text, StringComparison.Ordinal)) { return; } throw new Exception("Expected async user error: " + text); }
static byte[] ProfileData(string id, DateTimeOffset expiry, X509Certificate2 leaf, string[] devices)
{
    XElement D(params object[] values) => new("dict", values);
    XElement K(string k) => new("key", k);
    XElement S(string s) => new("string", s);
    var root = new XElement("plist", new XAttribute("version", "1.0"), D(K("UUID"), S(Guid.NewGuid().ToString()), K("Name"), S(id),
        K("TeamIdentifier"), new XElement("array", S("TESTTEAM01")), K("Platform"), new XElement("array", S("iOS")),
        K("ExpirationDate"), new XElement("date", expiry.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ")),
        K("ProvisionedDevices"), new XElement("array", devices.Select(S)),
        K("DeveloperCertificates"), new XElement("array", new XElement("data", Convert.ToBase64String(leaf.RawData))),
        K("Entitlements"), D(K("application-identifier"), S("TESTTEAM01." + id), K("com.apple.developer.team-identifier"), S("TESTTEAM01"), K("get-task-allow"), new XElement("true"))));
    var cms = new SignedCms(new ContentInfo(Encoding.UTF8.GetBytes("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" + root.ToString().Replace(" />", "/>"))));
    cms.ComputeSignature(new CmsSigner(leaf) { IncludeOption = X509IncludeOption.EndCertOnly });
    return cms.Encode();
}
static void MakeIpa(string path, string id, string? ext, string? unsafeEntry = null, bool encrypted = false)
{
    using var zip = ZipFile.Open(path, ZipArchiveMode.Create);
    void Put(string name, byte[] b) { using var st = zip.CreateEntry(name).Open(); st.Write(b); }
    string dir = "Payload/Demo.app/";
    // Binary plist generated with Python plistlib for the keys/values below.
    byte[] PlistFor(string bundle, string executable, string name)
    {
        if (bundle == "com.example.autoipa" && executable == "Demo" && name == "离线测试")
            return Convert.FromHexString("62706c6973743030d30102030405065f1013434642756e646c65446973706c61794e616d655f1012434642756e646c6545786563757461626c655f1012434642756e646c654964656e7469666965726479bb7ebf6d4b8bd55444656d6f5f1013636f6d2e6578616d706c652e6175746f697061080f253a4f585d0000000000000101000000000000000700000000000000000000000000000073");
        var doc = new XElement("plist", new XAttribute("version", "1.0"), new XElement("dict", new XElement("key", "CFBundleIdentifier"), new XElement("string", bundle), new XElement("key", "CFBundleExecutable"), new XElement("string", executable), new XElement("key", "CFBundleName"), new XElement("string", name)));
        return Encoding.UTF8.GetBytes("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" + doc);
    }
    Put(dir + "Info.plist", PlistFor(id, "Demo", "离线测试")); Put(dir + "Demo", Mach(encrypted));
    Put(dir + "界面.txt", Encoding.UTF8.GetBytes("fixture"));
    if (ext is not null) { dir += "PlugIns/DemoWidget.appex/"; Put(dir + "Info.plist", PlistFor(ext, "DemoWidget", "Widget")); Put(dir + "DemoWidget", Mach(false)); }
    if (unsafeEntry is not null) Put(unsafeEntry, [1]);
}
static byte[] Mach(bool encrypted)
{
    byte[] bytes = new byte[0xA000];
    using var bw = new BinaryWriter(new MemoryStream(bytes));
    void Write(params uint[] ns) { foreach (var n in ns) bw.Write(n); }
    void Name(string s) { var fixedName = new byte[16]; Encoding.ASCII.GetBytes(s).CopyTo(fixedName, 0); bw.Write(fixedName); }
    void Segment(string name, ulong vm, ulong len, ulong off, ulong file, uint prot, uint sectionCount)
    {
        Write(0x19, sectionCount == 1 ? 152u : 72u); Name(name); bw.Write(vm); bw.Write(len); bw.Write(off); bw.Write(file); Write(prot, prot, sectionCount, 0);
    }
    Write(0xfeedfacf, 0x0100000c, 0, 2, 4u + (encrypted ? 1u : 0u), 264u + (encrypted ? 24u : 0u), 0x200085, 0);
    Segment("__TEXT", 0x100000000, 0x4000, 0, 0x4000, 5, 1);
    Name("__text"); Name("__TEXT"); bw.Write(0x100000400UL); bw.Write(4UL); Write(0x400, 2, 0, 0, 0x80000400, 0, 0, 0);
    Segment("__LINKEDIT", 0x100004000, 0x6000, 0x4000, 0x6000, 1, 0);
    Write(0x80000028, 24); bw.Write(0x400UL); bw.Write(0UL);
    Write(0x1D, 16, 0x4000, 0x6000);
    if (encrypted) Write(0x2c, 24, 0x400, 4, 1, 0);
    bw.BaseStream.Position = 0x400; Write(0xd65f03c0);
    return bytes;
}
static void Verify(string path, byte[] profile, byte[] childProfile, X509Certificate2 signer)
{
    IpaInfo relocated = IpaInfo.Read(path);
    using var zip = ZipFile.OpenRead(path);
    foreach (var b in relocated.Bundles)
    {
        var main = b.Id == relocated.Main.Id;
        byte[] Read(string file) { using var s = zip.GetEntry(b.Path + "/" + file)!.Open(); using var mem = new MemoryStream(); s.CopyTo(mem); return mem.ToArray(); }
        Check(Read("embedded.mobileprovision").SequenceEqual(main ? profile : childProfile), "correct embedded profile: " + b.Id);
        Check(Read("_CodeSignature/CodeResources").Length > 30, "CodeResources for " + b.Id);
        var code = Read(b.Executable);
        MachO.RejectEncrypted(new MemoryStream(code), true);
        // This fixture's signature slot starts at 0x4000 and is a code signature superblob.
        int Big(int i) => System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(code.AsSpan(i, 4));
        const int baseOffset = 0x4000;
        Check((uint)Big(baseOffset) == 0xfade0cc0, "Mach-O SuperBlob");
        var slots = Enumerable.Range(0, Big(baseOffset + 8)).ToDictionary(i => Big(baseOffset + 12 + i * 8), i => baseOffset + Big(baseOffset + 16 + i * 8));
        var cmsOff = slots[0x10000]; var codeDirOff = slots[0];
        var cms = new SignedCms(new ContentInfo(code.AsSpan(codeDirOff, Big(codeDirOff + 4)).ToArray()), detached: true);
        cms.Decode(code.AsSpan(cmsOff + 8, Big(cmsOff + 4) - 8).ToArray()); cms.CheckSignature(true);
        Check(cms.SignerInfos[0].Certificate!.RawData.SequenceEqual(signer.RawData), "Mach-O signature verified with expected certificate");
    }
}

file sealed class FakeApple(ECDsa ec, Guid original, byte[] renewed, byte[] cert, string udid, string issuer) : HttpMessageHandler
{
    public int PostCount { get; private set; }
    public bool CertSessionVerified { get; private set; }
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken ct)
    {
        static byte[] Decode(string p) => Convert.FromBase64String(p.Replace('-', '+').Replace('_', '/') + new string('=', (4 - p.Length % 4) % 4));
        var jwt = r.Headers.Authorization!.Parameter!.Split('.');
        if (!ec.VerifyData(Encoding.ASCII.GetBytes(jwt[0] + "." + jwt[1]), Decode(jwt[2]), HashAlgorithmName.SHA256)) throw new InvalidDataException("Bad JWT signature");
        using var token = JsonDocument.Parse(Decode(jwt[1]));
        if (token.RootElement.GetProperty("iss").GetString() != issuer || token.RootElement.GetProperty("aud").GetString() != "appstoreconnect-v1") throw new InvalidDataException("Bad JWT claims");
        var path = r.RequestUri!.AbsolutePath; var q = Uri.UnescapeDataString(r.RequestUri.Query);
        object Row(string id, object attrs) => new { id, attributes = attrs };
        object payload = path switch
        {
            "/v1/profiles" when r.Method == HttpMethod.Get && q.Contains("filter[name]") => new { data = Array.Empty<object>() },
            "/v1/profiles" when r.Method == HttpMethod.Get => new { data = new[] { Row("source", new { uuid = original.ToString() }), Row("extension", new { uuid = GetExtensionUuid() }) } },
            "/v1/profiles/source/bundleId" => new { data = Row("bundle", new { identifier = "com.example.autoipa" }) },
            "/v1/profiles/extension/bundleId" => new { data = Row("extension-bundle", new { identifier = "com.example.autoipa.widget" }) },
            _ when path.EndsWith("/certificates") => new { data = new[] { Row("certificate", new { certificateContent = Convert.ToBase64String(cert) }) } },
            _ when path.EndsWith("/devices") => new { data = new[] { Row("device", new { udid, status = "ENABLED" }) } },
            "/v1/profiles" when r.Method == HttpMethod.Post => await Post(),
            _ => throw new InvalidDataException("Unexpected path " + path)
        };
        return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json") };
        async Task<object> Post()
        {
            PostCount++;
            using var doc = JsonDocument.Parse(await r.Content!.ReadAsStringAsync(ct));
            var data = doc.RootElement.GetProperty("data"); var rel = data.GetProperty("relationships");
            CertSessionVerified = data.GetProperty("attributes").GetProperty("profileType").GetString() == "IOS_APP_DEVELOPMENT" &&
                rel.GetProperty("bundleId").GetProperty("data").GetProperty("id").GetString() == "bundle" &&
                rel.GetProperty("certificates").GetProperty("data")[0].GetProperty("id").GetString() == "certificate" &&
                rel.GetProperty("devices").GetProperty("data")[0].GetProperty("id").GetString() == "device";
            return new { data = Row("renewed", new { profileContent = Convert.ToBase64String(renewed) }) };
        }
    }
    public string ExtensionUuid { private get; set; } = "";
    private string GetExtensionUuid() => ExtensionUuid;
    protected override void Dispose(bool disposing) { /* Tests share this stateless mock across client instances. */ }
}

file sealed class RecordingProgress : IProgress<string>
{
    public List<string> Messages { get; } = [];
    public void Report(string value) => Messages.Add(value);
}

file sealed class SimulatedFree : IFreeCommands
{
    private const string UdId = "00000000-0000000000000000";
    private const string Bundle = "com.example.test.free";
    private string? saved;
    private DateTimeOffset expiry = DateTimeOffset.UtcNow.AddDays(-1);
    internal bool Authenticated, WifiOnly, WrongDevice, RecordChanged, FailRefresh, Exported;
    public Task<JsonElement> Call(string[] command, IProgress<string>? progress = null)
    {
        object response = command[0] switch
        {
            "login" when command.SequenceEqual(new[] {"login", "--status"}) => new { authenticated = Authenticated },
            "devices" => new[] { new { connection_type = WifiOnly ? "Network" : "USB", serial = WrongDevice ? "00000001-0000000000000000" : UdId } },
            "sideload" when command.Contains("--remove-extensions") && command.Contains("usb") && command.Contains(UdId) => Install(command),
            "installs" => new[] { new { bundle_id = Bundle, udid = UdId, source_ipa = RecordChanged ? "unexpected.ipa" : saved, expires_at = expiry.ToString("O") } },
            "refresh" when command.Contains(Bundle) && command.Contains("usb") => Refresh(),
            _ => throw new Exception("Unexpected free provider command.")
        };
        return Task.FromResult(JsonSerializer.SerializeToElement(response));
    }
    private object Install(string[] command)
    {
        saved = command[1];
        Exported = command.Contains("--keep-signed") && command.Contains("--signed-dir");
        return new { status = "installed", bundle_id = Bundle, udid = UdId, expires_at = expiry.ToString("O") };
    }
    private object Refresh()
    {
        if (FailRefresh) return new { status = "done", refreshed = new[] { new { status = "error", bundle_id = Bundle, error = "No device" } } };
        expiry = DateTimeOffset.UtcNow.AddDays(7);
        return new { status = "done", refreshed = new[] { new { status = "installed", bundle_id = Bundle, expires_at = expiry.ToString("O") } } };
    }
}

file static class Bytes
{
    internal static bool ContainsSequence(this Span<byte> haystack, ReadOnlySpan<byte> needle) => ((ReadOnlySpan<byte>)haystack).IndexOf(needle) >= 0;
}
