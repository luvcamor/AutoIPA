namespace AutoIPA;

internal static class FreeBackground
{
    private static string StatusFile => Path.Combine(PortableRuntime.FreeRoot, "background.txt");
    internal static string? Read()
    {
        try { return File.Exists(StatusFile) ? File.ReadAllText(StatusFile) : null; }
        catch (IOException) { return null; }
    }
    internal static void Clear() => Store.TryDelete(StatusFile);
    internal static async Task<int> Run()
    {
        var root = PortableRuntime.FreeRoot;
        var last = FreeWorkflow.ReadLast(root);
        if (last is null || last.ExpiresAt > DateTimeOffset.UtcNow.AddDays(2)) return 0;
        try
        {
            var result = await new FreeWorkflow(root, new FreeCommands(PortableRuntime.Prepare(root))).Refresh(onlyIfDue: true);
            Write(result.ExpiresAt is { } time ? $"后台续签完成，有效期至 {time.ToLocalTime():yyyy-MM-dd HH:mm}。" : "后台续签完成。");
            return 0;
        }
        catch (Exception e)
        {
            Write("上次后台续签未完成：" + Workflow.Explain(e));
            return 1;
        }
    }
    private static void Write(string message)
    {
        var temp = StatusFile + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllText(temp, $"{DateTimeOffset.Now:MM-dd HH:mm}　{message}");
            File.Move(temp, StatusFile, overwrite: true);
        }
        catch (IOException) { }
        finally { Store.TryDelete(temp); }
    }
}
