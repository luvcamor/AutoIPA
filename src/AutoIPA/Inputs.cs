using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using System.Buffers.Binary;
using System.Text;

namespace AutoIPA;

internal class UserError(string message) : Exception(message);
internal record Profile(Guid Uuid, string Name, string Bundle, string Team, string Prefix, DateTimeOffset Expiry,
    string[] Devices, byte[][] Certificates, bool Development, byte[] Bytes)
{
    public string Kind => Development ? "IOS_APP_DEVELOPMENT" : "IOS_APP_ADHOC";
    public bool HasCertificate(X509Certificate2 cert) => Certificates.Any(c => c.AsSpan().SequenceEqual(cert.RawData));
    public static Profile Parse(byte[] bytes)
    {
        if (bytes.Length is 0 or > 8_000_000) throw new UserError("描述文件大小异常。");
        try
        {
            var cms = new SignedCms(); cms.Decode(bytes); cms.CheckSignature(verifySignatureOnly: true);
            // This checks integrity, not the trust policy applied by a real iPhone.
            var d = Plist.XmlDict(cms.ContentInfo.Content);
            var ent = Plist.Dict(d["Entitlements"]);
            var team = d["TeamIdentifier"].Elements("string").Single().Value;
            var id = ent["application-identifier"].Value;
            var dot = id.IndexOf('.');
            if (dot <= 0 || !Plist.IsBundle(id[(dot + 1)..]))
                throw new UserError("仅支持与 IPA 精确 Bundle ID 匹配的描述文件，不支持通配符。");
            var devices = d.TryGetValue("ProvisionedDevices", out var array)
                ? array.Elements("string").Select(x => x.Value.ToUpperInvariant()).Distinct().Order().ToArray() : [];
            if (devices.Length == 0 || (d.TryGetValue("ProvisionsAllDevices", out var all) && all.Name == "true") ||
                !d.TryGetValue("Platform", out var platform) || !platform.Elements("string").Any(x => x.Value == "iOS"))
                throw new UserError("请使用包含注册设备的 iOS 开发或 Ad Hoc 描述文件，不支持 App Store 或企业分发描述文件。");
            var certs = d["DeveloperCertificates"].Elements("data").Select(x => Convert.FromBase64String(x.Value)).ToArray();
            if (certs.Length == 0) throw new UserError("描述文件没有关联签名证书。");
            return new(Guid.Parse(d["UUID"].Value), d["Name"].Value, id[(dot + 1)..], team, id[..dot],
                XmlConvert.ToDateTimeOffset(d["ExpirationDate"].Value), devices, certs,
                ent.TryGetValue("get-task-allow", out var task) && task.Name == "true", bytes);
        }
        catch (UserError) { throw; }
        catch (Exception e) when (e is CryptographicException or XmlException or ArgumentException or FormatException or InvalidOperationException or KeyNotFoundException or InvalidDataException or OverflowException)
        { throw new UserError("无法读取描述文件。请导入完整、未经修改的 .mobileprovision 文件。"); }
    }
    public bool Compatible(Profile other) => Bundle == other.Bundle && Team == other.Team && Prefix == other.Prefix &&
        Development == other.Development && Devices.All(other.Devices.Contains);
}

internal record AppBundle(string Path, string Id, string Executable, string Name);
internal record IpaInfo(AppBundle Main, AppBundle[] Bundles)
{
    internal static IpaInfo Read(string path)
    {
        try
        {
            using var zip = ZipFile.OpenRead(path);
            if (zip.Entries.Count > 100_000) throw new UserError("IPA 中的文件数量超过安全限制。");
            var paths = new Dictionary<string, ZipArchiveEntry>(StringComparer.OrdinalIgnoreCase);
            var dirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            long total = 0;
            foreach (var e in zip.Entries)
            {
                var name = e.FullName;
                var isDir = name.EndsWith('/');
                var pieces = (isDir ? name[..^1] : name).Split('/');
                var mode = (e.ExternalAttributes >> 16) & 0xF000;
                if (name.Length > 1000 || pieces.Length > 64 || pieces.Any(UnsafeSegment) ||
                    mode is not (0 or 0x4000 or 0x8000) || (e.ExternalAttributes & 0x400) != 0 ||
                    (mode == 0x4000 && !isDir) || (isDir && e.Length != 0))
                    throw new UserError("IPA 压缩包含不安全的路径或特殊文件，未解包。");
                if (!paths.TryAdd(string.Join('/', pieces), e)) throw new UserError("IPA 压缩包含重复路径，未解包。");
                for (var i = 1; i < pieces.Length; i++) dirs.Add(string.Join('/', pieces.Take(i)));
                if (e.Length < 0 || e.Length > 8L * 1024 * 1024 * 1024 - total) throw new UserError("IPA 解包后超过 8 GB。");
                total += e.Length;
            }
            if (dirs.Any(d => paths.TryGetValue(d, out var e) && !e.FullName.EndsWith('/')))
                throw new UserError("IPA 压缩包的文件与目录路径冲突。");
            var mains = paths.Keys.Select(x => x.Split('/')).Where(p => p.Length >= 3 && p[0] == "Payload" &&
                    p[1].EndsWith(".app", StringComparison.OrdinalIgnoreCase))
                .Select(p => $"{p[0]}/{p[1]}").Distinct(StringComparer.Ordinal).ToArray();
            if (mains.Length != 1) throw new UserError("IPA 应包含一个 Payload 下的主应用。");
            var mainPath = mains[0];
            var children = paths.Keys.Where(x => x.StartsWith(mainPath + '/', StringComparison.OrdinalIgnoreCase))
                .SelectMany(x => Ancestors(x)).Distinct(StringComparer.OrdinalIgnoreCase)
                .Where(x => x != mainPath && (x.EndsWith(".appex", StringComparison.OrdinalIgnoreCase) || x.EndsWith(".app", StringComparison.OrdinalIgnoreCase)))
                .Order(StringComparer.Ordinal).ToArray();
            if (children.Length > 32) throw new UserError("该应用包含的扩展太多。");
            AppBundle ReadApp(string appPath)
            {
                if (!paths.TryGetValue(appPath + "/Info.plist", out var meta) || meta.Length is <= 0 or > 2_000_000)
                    throw new UserError("IPA 缺少可读取的应用 Info.plist。");
                using var s = meta.Open(); var bytes = new byte[(int)meta.Length]; s.ReadExactly(bytes);
                var data = Plist.Strings(bytes);
                var id = data.GetValueOrDefault("CFBundleIdentifier", "");
                var exe = data.GetValueOrDefault("CFBundleExecutable", "");
                if (!Plist.IsBundle(id) || UnsafeSegment(exe) || !paths.TryGetValue(appPath + "/" + exe, out var code) || code.Length < 32)
                    throw new UserError("IPA 缺少有效的 Bundle ID 或应用可执行文件。");
                using var executable = code.Open(); MachO.RejectEncrypted(executable);
                return new(appPath, id, exe, data.GetValueOrDefault("CFBundleDisplayName", data.GetValueOrDefault("CFBundleName", id)));
            }
            var main = ReadApp(mainPath);
            var bundles = new[] { main }.Concat(children.Select(ReadApp)).ToArray();
            if (bundles.Select(x => x.Id).Distinct().Count() != bundles.Length) throw new UserError("IPA 中应用与扩展的 Bundle ID 重复。");
            return new(main, bundles);
        }
        catch (Exception e) when (e is InvalidDataException or EndOfStreamException or XmlException or OverflowException or ArgumentException or IndexOutOfRangeException)
        { throw new UserError("无法读取 IPA。请检查压缩包和 Info.plist 是否完整。"); }
    }
    private static bool UnsafeSegment(string s) => s.Length is 0 or > 255 || s is "." or ".." || s.EndsWith('.') || s.EndsWith(' ') ||
        s.Any(c => c < 32 || "\\/:*?\"<>|".Contains(c)) || Regex.IsMatch(s.Split('.')[0].TrimEnd(), @"\A(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[0-9¹²³]|LPT[0-9¹²³])\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static IEnumerable<string> Ancestors(string path)
    {
        for (var at = path.LastIndexOf('/'); at > 0; at = path.LastIndexOf('/', at - 1)) yield return path[..at];
    }
}

internal static class Plist
{
    private static readonly Regex BundlePattern = new(@"\A[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\z", RegexOptions.CultureInvariant);
    internal static bool IsBundle(string s) => s.Length is > 0 and <= 255 && BundlePattern.IsMatch(s);
    internal static Dictionary<string, XElement> XmlDict(byte[] bytes)
    {
        using var xml = XmlReader.Create(new MemoryStream(bytes), new XmlReaderSettings
        { DtdProcessing = DtdProcessing.Ignore, XmlResolver = null, MaxCharactersInDocument = 8_000_000 });
        return Dict(XDocument.Load(xml).Root?.Element("dict") ?? throw new InvalidDataException());
    }
    internal static Dictionary<string, XElement> Dict(XElement node)
    {
        if (node.Name != "dict") throw new InvalidDataException();
        var parts = node.Elements().ToArray(); var result = new Dictionary<string, XElement>(StringComparer.Ordinal);
        if (parts.Length % 2 != 0) throw new InvalidDataException();
        for (int i = 0; i < parts.Length; i += 2)
            if (parts[i].Name != "key" || !result.TryAdd(parts[i].Value, parts[i + 1])) throw new InvalidDataException();
        return result;
    }
    internal static Dictionary<string, string> Strings(byte[] bytes)
    {
        if (!bytes.AsSpan().StartsWith("bplist00"u8)) return XmlDict(bytes).Where(x => x.Value.Name == "string").ToDictionary(x => x.Key, x => x.Value.Value);
        if (bytes.Length < 40) throw new InvalidDataException();
        var trailer = bytes.Length - 32;
        var offSize = bytes[trailer + 6]; var refSize = bytes[trailer + 7];
        int Num(int offset, int width)
        {
            if (width is < 1 or > 8 || offset < 0 || offset > bytes.Length - width) throw new InvalidDataException();
            ulong read = 0; for (int j = 0; j < width; j++) read = (read << 8) | bytes[offset + j];
            if (read > int.MaxValue) throw new InvalidDataException(); return (int)read;
        }
        var count = Num(trailer + 8, 8); var top = Num(trailer + 16, 8); var table = Num(trailer + 24, 8);
        if (count < 1 || count > 100_000 || top >= count || offSize is < 1 or > 8 || refSize is < 1 or > 8 ||
            table < 8 || table > trailer - count * offSize) throw new InvalidDataException();
        int Off(int index)
        {
            if (index >= count) throw new InvalidDataException();
            var off = Num(table + index * offSize, offSize); return off >= 8 && off < table ? off : throw new InvalidDataException();
        }
        int Len(ref int pointer)
        {
            int length = bytes[pointer++] & 15;
            if (length != 15) return length;
            if (pointer >= table || bytes[pointer] is < 0x10 or > 0x13) throw new InvalidDataException();
            var width = 1 << (bytes[pointer++] & 15);
            length = Num(pointer, width); pointer += width; if (pointer > table) throw new InvalidDataException(); return length;
        }
        string? Text(int index)
        {
            int p = Off(index), kind = bytes[p] >> 4;
            if (kind is not (5 or 6 or 7)) return null;
            int n = Len(ref p); if (n > (table - p) / (kind == 6 ? 2 : 1)) throw new InvalidDataException();
            return kind == 6 ? Encoding.BigEndianUnicode.GetString(bytes, p, n * 2) : Encoding.UTF8.GetString(bytes, p, n);
        }
        int root = Off(top);
        if (bytes[root] >> 4 != 13) throw new InvalidDataException();
        var len = Len(ref root);
        if (len > (table - root) / (2 * refSize)) throw new InvalidDataException();
        var output = new Dictionary<string, string>(StringComparer.Ordinal);
        for (int j = 0; j < len; j++)
        {
            var key = Text(Num(root + j * refSize, refSize));
            var value = Text(Num(root + (len + j) * refSize, refSize));
            if (key is not null && value is not null && !output.TryAdd(key, value)) throw new InvalidDataException();
        }
        return output;
    }
}

internal static class MachO
{
    // Zip streams are not seekable, so read monotonically to each architecture's load commands.
    internal static void RejectEncrypted(Stream stream, bool requireSignature = false)
    {
        long position = 0;
        uint U(bool big) { Span<byte> buf = stackalloc byte[4]; stream.ReadExactly(buf); position += 4; return big ? BinaryPrimitives.ReadUInt32BigEndian(buf) : BinaryPrimitives.ReadUInt32LittleEndian(buf); }
        ulong U64(bool big) { ulong first = U(big), second = U(big); return big ? (first << 32) + second : (second << 32) + first; }
        void Advance(long to)
        {
            if (to < position || to > 256 * 1024 * 1024) throw new InvalidDataException();
            Span<byte> bytes = stackalloc byte[1024];
            while (position < to) { int n = (int)Math.Min(to - position, bytes.Length); stream.ReadExactly(bytes[..n]); position += n; }
        }
        void Slice(uint magic)
        {
            var big = magic is 0xfeedface or 0xfeedfacf;
            var wide = magic is 0xfeedfacf or 0xcffaedfe;
            if (!big && magic is not (0xcefaedfe or 0xcffaedfe)) throw new InvalidDataException();
            Advance(position + 12); var n = U(big); var bytes = U(big); Advance(position + (wide ? 8 : 4));
            if (n > 10_000 || bytes > 16_000_000 || n > bytes / 8) throw new InvalidDataException();
            var end = position + bytes; bool signed = false;
            for (int j = 0; j < n; j++)
            {
                long start = position; var type = U(big); var size = U(big);
                if (size < 8 || start + size > end) throw new InvalidDataException();
                if (type == 0x1D && size >= 16) { var dataOff = U(big); var dataSize = U(big); signed |= dataOff > 0 && dataSize >= 12; }
                if (type is 0x21 or 0x2C)
                {
                    if (size < 20) throw new InvalidDataException();
                    Advance(start + 16); if (U(big) != 0) throw new UserError("这个 IPA 包含 App Store 加密的可执行文件，不能直接重新签名。请使用你有权限分发的未加密 IPA。");
                }
                Advance(start + size);
            }
            if (requireSignature && !signed) throw new UserError("签名结果缺少 Mach-O 代码签名。");
        }
        var initial = U(true);
        if (initial is not (0xcafebabe or 0xcafebabf or 0xbebafeca or 0xbfbafeca)) { Slice(initial); return; }
        var be = initial is 0xcafebabe or 0xcafebabf; var fatWide = initial is 0xcafebabf or 0xbfbafeca;
        var slices = U(be); if (slices is 0 or > 16) throw new InvalidDataException();
        var offsets = new long[slices];
        for (int j = 0; j < slices; j++)
        {
            Advance(position + 8); var offset = fatWide ? U64(be) : U(be);
            if (offset > int.MaxValue) throw new InvalidDataException(); offsets[j] = (long)offset;
            Advance(position + (fatWide ? 16 : 8));
        }
        foreach (var offset in offsets.Order()) { Advance(offset); Slice(U(true)); }
    }
}
