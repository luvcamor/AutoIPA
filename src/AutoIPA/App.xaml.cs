using System.Windows;

namespace AutoIPA;

public partial class App : Application
{
    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        if (e.Args is ["--renew"])
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            var code = 0;
            try { await Task.Run(() => new Workflow(new Store(Store.DefaultPath)).Run(true)); }
            catch { code = 1; }
            Shutdown(code);
        }
        else if (e.Args is ["--free-renew"])
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            Shutdown(await Task.Run(FreeBackground.Run));
        }
        else if (e.Args is ["--portable-test"] or ["--portable-test", _])
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            var code = 0;
            try
            {
                var isolated = e.Args.Length == 2 ? Path.GetFullPath(e.Args[1]) : PortableRuntime.FreeRoot;
                var engine = PortableRuntime.Prepare(isolated);
                var commands = new FreeCommands(engine);
                var actual = await commands.Call(["version"]);
                var login = await commands.Call(["login", "--status"]);
                if (!login.TryGetProperty("authenticated", out _)) code = 1;
                if (FreeWorkflow.Text(actual, "version") != PortableRuntime.ProviderVersion) code = 1;
                if (!File.Exists(PortableRuntime.Zsign(isolated))) code = 1;
            }
            catch { code = 1; }
            Shutdown(code);
        }
        else if (e.Args is ["--p12"]) new MainWindow().Show();
        else new FreeWindow(e.Args is [var file] && Path.GetExtension(file).Equals(".ipa", StringComparison.OrdinalIgnoreCase) ? file : null).Show();
    }
}
