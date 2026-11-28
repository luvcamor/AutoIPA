using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace AutoIPA;

internal record ApiTemplate(string Bundle, string Certificate, string[] Devices, string Kind);

internal sealed class AppleApi : IDisposable
{
    private static readonly Uri Root = new("https://api.appstoreconnect.apple.com/");
    private readonly ApiKey key;
    private readonly HttpClient client;
    internal AppleApi(ApiKey key, HttpMessageHandler? handler = null)
    {
        this.key = key;
        if (!Guid.TryParse(key.Issuer, out _) || !Regex.IsMatch(key.Id, @"\A[A-Z0-9]{10}\z"))
            throw new UserError("请输入有效的 Issuer ID（UUID）和 10 位团队 Key ID。");
        using var ecdsa = CreateKey();
        client = new HttpClient(handler ?? new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(35) };
    }
    private ECDsa CreateKey()
    {
        var ec = ECDsa.Create();
        try
        {
            ec.ImportFromPem(key.Pem);
            if (ec.ExportParameters(true).Curve.Oid.Value != "1.2.840.10045.3.1.7") throw new CryptographicException();
            return ec;
        }
        catch (Exception ex) when (ex is ArgumentException or CryptographicException)
        { ec.Dispose(); throw new UserError("无法读取 Apple 团队 API 的 .p8 私钥。"); }
    }
    private string Token()
    {
        static string Part(byte[] data) => Convert.ToBase64String(data).Replace('+', '-').Replace('/', '_').TrimEnd('=');
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var h = Part(JsonSerializer.SerializeToUtf8Bytes(new { alg = "ES256", kid = key.Id, typ = "JWT" }));
        var p = Part(JsonSerializer.SerializeToUtf8Bytes(new { iss = key.Issuer, iat = now, exp = now + 600, aud = "appstoreconnect-v1" }));
        using var ec = CreateKey();
        return $"{h}.{p}.{Part(ec.SignData(Encoding.ASCII.GetBytes(h + "." + p), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))}";
    }
    internal async Task<ApiTemplate> Locate(Profile profile, X509Certificate2 cert)
    {
        var existing = await Find("/v1/profiles?limit=200&fields[profiles]=uuid&filter[profileType]=" + profile.Kind,
            item => Guid.TryParse(Attrs(item).GetProperty("uuid").GetString(), out var uuid) && uuid == profile.Uuid);
        if (existing is not { } item)
            throw new UserError($"Apple 团队内找不到 {profile.Bundle} 的原描述文件。请在该团队创建并导入一个新描述文件，再配置自动续签。");
        string id = Uri.EscapeDataString(Id(item));
        var bundle = (await Request($"/v1/profiles/{id}/bundleId?fields[bundleIds]=identifier")).GetProperty("data");
        if (Attrs(bundle).GetProperty("identifier").GetString() != profile.Bundle)
            throw new UserError("Apple API 返回的 Bundle ID 与描述文件不匹配。");
        var certificate = await Find($"/v1/profiles/{id}/certificates?limit=200&fields[certificates]=certificateContent",
            c => Attrs(c).TryGetProperty("certificateContent", out var content) && content.ValueKind == JsonValueKind.String &&
                Convert.FromBase64String(content.GetString()!).AsSpan().SequenceEqual(cert.RawData));
        if (certificate is not { } match) throw new UserError("Apple API 找不到与当前 P12 匹配的证书。");
        var devices = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        await Find($"/v1/profiles/{id}/devices?limit=200&fields[devices]=udid,status", d =>
        {
            var a = Attrs(d);
            if (a.GetProperty("status").GetString() == "ENABLED" && a.GetProperty("udid").GetString() is { } udid) devices[udid] = Id(d);
            return false;
        });
        if (profile.Devices.Any(d => !devices.ContainsKey(d))) throw new UserError($"{profile.Bundle} 的部分设备在 Apple 团队内找不到或已禁用，请更新描述文件和设备名单。");
        return new(Id(bundle), Id(match), profile.Devices.Select(d => devices[d]).ToArray(), profile.Kind);
    }
    internal async Task<Profile> Renew(Profile previous, ApiTemplate template, X509Certificate2 cert, DateTimeOffset now)
    {
        var attempt = now.UtcDateTime.ToString("yyyyMMdd", System.Globalization.CultureInfo.InvariantCulture);
        var name = $"AutoIPA {previous.Uuid:N} {attempt}";
        var path = $"/v1/profiles?limit=20&filter[name]={Uri.EscapeDataString(name)}&fields[profiles]=name,profileContent";
        var existing = await Find(path, i => Attrs(i).GetProperty("name").GetString() == name);
        if (existing is null)
        {
            var body = new { data = new { type = "profiles", attributes = new { name, profileType = template.Kind }, relationships = new
            {
                bundleId = new { data = new { type = "bundleIds", id = template.Bundle } },
                certificates = new { data = new[] { new { type = "certificates", id = template.Certificate } } },
                devices = new { data = template.Devices.Select(id => new { type = "devices", id }).ToArray() }
            } } };
            existing = (await Request("/v1/profiles", body)).GetProperty("data");
        }
        var attributes = Attrs(existing.Value);
        if (!attributes.TryGetProperty("profileContent", out var content) || content.ValueKind != JsonValueKind.String)
        {
            var id = Uri.EscapeDataString(Id(existing.Value));
            attributes = Attrs((await Request($"/v1/profiles/{id}?fields[profiles]=profileContent")).GetProperty("data"));
            content = attributes.GetProperty("profileContent");
        }
        var result = Profile.Parse(Convert.FromBase64String(content.GetString()!));
        var covered = result.Expiry < new DateTimeOffset(cert.NotAfter) ? result.Expiry : new DateTimeOffset(cert.NotAfter);
        if (!previous.Compatible(result) || !result.HasCertificate(cert) || result.Uuid == previous.Uuid ||
            covered <= previous.Expiry || covered < now.AddHours(24))
            throw new UserError($"Apple 返回的新描述文件没有延长可用期，或团队、证书、设备名单不匹配：{previous.Bundle}。请检查签名证书是否需要更换。");
        return result;
    }
    private async Task<JsonElement?> Find(string path, Func<JsonElement, bool> match)
    {
        for (int pages = 0; pages < 60; pages++)
        {
            var root = await Request(path);
            foreach (var item in root.GetProperty("data").EnumerateArray()) if (match(item)) return item;
            if (!root.TryGetProperty("links", out var links) || !links.TryGetProperty("next", out var next) ||
                next.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(next.GetString())) return null;
            path = next.GetString()!;
        }
        throw new UserError("Apple 团队的查询结果过多，无法定位模板。请手动导入新描述文件。");
    }
    private static JsonElement Attrs(JsonElement item) => item.GetProperty("attributes");
    private static string Id(JsonElement item) => item.GetProperty("id").GetString() ?? throw new JsonException();
    private async Task<JsonElement> Request(string path, object? body = null)
    {
        var uri = new Uri(Root, path);
        if (uri.Scheme != Root.Scheme || uri.Authority != Root.Authority || !string.IsNullOrEmpty(uri.UserInfo) || !uri.AbsolutePath.StartsWith("/v1/", StringComparison.Ordinal))
            throw new UserError("Apple API 返回了不受信任的分页链接。");
        using var req = new HttpRequestMessage(body is null ? HttpMethod.Get : HttpMethod.Post, uri);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Token());
        if (body is not null) req.Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");
        try
        {
            using var res = await client.SendAsync(req);
            if (!res.IsSuccessStatusCode)
            {
                var status = (int)res.StatusCode;
                var hint = res.StatusCode switch
                {
                    HttpStatusCode.Unauthorized => "请检查团队 Issuer ID、Key ID、P8 和 Windows 系统时间。",
                    HttpStatusCode.Forbidden => "请检查团队 API Key 权限。建议使用该团队的 Admin 团队密钥。",
                    HttpStatusCode.NotFound => "团队中可能已删除了描述文件或其关联资源。",
                    HttpStatusCode.Conflict => "请在 Apple Developer 检查设备、证书、Bundle ID 或描述文件是否冲突。",
                    HttpStatusCode.TooManyRequests => "Apple 请求过多，请稍后重试。",
                    _ => "请稍后重试，或在 Apple Developer 检查对应的签名资料。"
                };
                throw new UserError($"Apple API 请求失败（HTTP {status}）。{hint}");
            }
            using var stream = await res.Content.ReadAsStreamAsync();
            using var doc = await JsonDocument.ParseAsync(stream);
            return doc.RootElement.Clone();
        }
        catch (HttpRequestException) { throw new UserError("无法连接 Apple API，请检查网络后重试。"); }
        catch (OperationCanceledException) { throw new UserError("连接 Apple API 超时，请检查网络后重试。"); }
        catch (JsonException) { throw new UserError("Apple API 返回了无法读取的数据，请稍后重试。"); }
    }
    public void Dispose() => client.Dispose();
}
