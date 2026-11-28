using System.Diagnostics;
using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Media;
using Microsoft.Win32;

namespace AutoIPA;

public partial class MainWindow : Window
{
    private readonly Store store = new(Store.DefaultPath);
    private readonly Workflow workflow;
    private bool busy;
    private bool scheduled;
    public MainWindow()
    {
        InitializeComponent();
        workflow = new(store);
        Loaded += (_, _) => { scheduled = WindowsSchedule.Enabled(); Refresh(); };
        Activated += (_, _) => { if (!busy && IsLoaded) Refresh(); };
        Closing += (_, e) => { if (busy) e.Cancel = true; };
    }
    private void Refresh(string? error = null)
    {
        try
        {
            var settings = store.Read();
            var job = settings.Job;
            var recent = settings.Result;
            var result = recent?.Input == job?.Input ? recent : null;
            if (result is not null && !File.Exists(store.ResolveOutput(result))) result = null;
            var now = DateTimeOffset.Now;
            JobName.Text = job?.Name ?? "拖放 IPA 到这里";
            JobDetails.Text = job is null ? "支持你有权分发的、未加密的 .ipa" : $"{job.OriginalName}  ·  {job.Bundle}";
            Credential.Content = store.HasIdentity ? "管理凭据…" : "导入凭据…";
            CredentialDetails.Text = store.HasIdentity ? "P12 和描述文件已保存到此 Windows 用户。" : "首次使用需导入 P12 和匹配的 .mobileprovision。";
            AutoDetails.Text = scheduled && store.HasApi ? "已开启：登录或每天检查，临近到期自动申请新描述文件。" :
                store.HasApi ? "Apple API 已配置，后台未开启；点击签名时仍可续签。" : "未开启。不用 API 也可以手动更新描述文件再签名。";
            ResultLabel.Text = result is null ? "当前 IPA 尚未签名" : result.Expiry <= now ? "上次生成的 IPA 已到期" : "已签名 · 有效期至 " + result.Expiry.ToLocalTime().ToString("yyyy-MM-dd HH:mm");
            var s = settings.Status;
            var message = error ?? s?.Message ?? (job is null ? "先选择一个 IPA。" : store.HasIdentity ? "准备就绪，可以一键签名。" : "接下来导入签名凭据。" );
            if (error is null && s?.Stage == "checked" && result is not null)
                message = $"上次后台检查 {s.Time.ToLocalTime():MM-dd HH:mm}。{message}";
            Say(message, error is not null || s?.Stage == "error" || result?.Expiry <= now ? "Danger" : "Muted");
            ShowOutput.IsEnabled = !busy && recent is not null && File.Exists(store.ResolveOutput(recent));
            Run.IsEnabled = !busy && job is not null && store.HasIdentity;
            Pick.IsEnabled = Credential.IsEnabled = !busy;
            Auto.IsEnabled = !busy && (store.HasIdentity || store.HasApi);
        }
        catch (Exception e) { Say(error ?? Workflow.Explain(e), "Danger"); }
    }
    private void Say(string message, string color)
    {
        State.Text = message; State.Foreground = (Brush)FindResource(color);
        if (UIElementAutomationPeer.FromElement(State) is { } peer) peer.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
    }
    private async Task Do(Func<Task> action, string starting)
    {
        if (busy) return;
        busy = true;
        Pick.IsEnabled = Credential.IsEnabled = Auto.IsEnabled = Run.IsEnabled = ShowOutput.IsEnabled = false;
        Progress.Visibility = SystemParameters.ClientAreaAnimation ? Visibility.Visible : Visibility.Collapsed;
        Say(starting, "Accent");
        string? error = null;
        try { await Task.Run(action); }
        catch (Exception e) { error = Workflow.Explain(e); }
        finally { busy = false; Progress.Visibility = Visibility.Collapsed; Refresh(error); }
    }
    private async Task Import(string name) => await Do(() => { workflow.ImportIpa(name); return Task.CompletedTask; }, "正在检查并保存 IPA…");
    private async void Pick_Click(object sender, RoutedEventArgs e)
    {
        var file = new OpenFileDialog { Filter = "iOS 应用 (*.ipa)|*.ipa", Title = "选择要签名的 IPA" };
        if (file.ShowDialog(this) == true) await Import(file.FileName);
    }
    private void OnDragOver(object sender, DragEventArgs e)
    {
        var ok = !busy && e.Data.GetData(DataFormats.FileDrop) is string[] { Length: 1 } files && Path.GetExtension(files[0]).Equals(".ipa", StringComparison.OrdinalIgnoreCase);
        e.Effects = ok ? DragDropEffects.Copy : DragDropEffects.None;
        DropCard.BorderBrush = (Brush)FindResource(ok ? "Accent" : "Line"); e.Handled = true;
    }
    private void OnDragLeave(object sender, DragEventArgs e) => DropCard.BorderBrush = (Brush)FindResource("Line");
    private async void OnDrop(object sender, DragEventArgs e)
    {
        e.Handled = true;
        OnDragLeave(sender, e);
        if (!busy && e.Data.GetData(DataFormats.FileDrop) is string[] { Length: 1 } files) await Import(files[0]);
    }
    private async void Run_Click(object sender, RoutedEventArgs e)
    {
        var reports = new Progress<string>(message => { if (busy) Say(message, "Accent"); });
        await Do(() => workflow.Run(false, reports), "正在检查签名资料…");
    }
    private void Credential_Click(object sender, RoutedEventArgs e) { new SetupWindow(this, store, workflow, false).ShowDialog(); Refresh(); }
    private void Auto_Click(object sender, RoutedEventArgs e) { new SetupWindow(this, store, workflow, true).ShowDialog(); scheduled = WindowsSchedule.Enabled(); Refresh(); }
    private void Output_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (store.Read().Result is { } result)
                Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{store.ResolveOutput(result)}\"") { UseShellExecute = false });
        }
        catch (Exception error) { Say(Workflow.Explain(error), "Danger"); }
    }
}

internal sealed class SetupWindow : Window
{
    private readonly StackPanel fields = new();
    private readonly TextBlock note = new() { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 9, 0, 10) };
    private readonly WrapPanel actions = new();
    private bool busy;
    internal SetupWindow(Window owner, Store store, Workflow flow, bool auto)
    {
        Owner = owner;
        Style = (Style)Application.Current.FindResource(typeof(Window));
        Icon = owner.Icon;
        Title = auto ? "自动续签 · AutoIPA" : "签名凭据 · AutoIPA";
        Width = 620; MaxHeight = Math.Max(420, SystemParameters.WorkArea.Height - 50);
        MaxWidth = SystemParameters.WorkArea.Width; MinWidth = 451; SizeToContent = SizeToContent.Height;
        WindowStartupLocation = WindowStartupLocation.CenterOwner; ResizeMode = ResizeMode.NoResize;
        ShowInTaskbar = false;
        fields.Margin = new Thickness(25, 19, 25, 16);
        Content = new ScrollViewer { Content = fields, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        fields.Children.Add(new TextBlock { Text = auto ? "设置自动续签" : "导入签名凭据", FontSize = 25, FontWeight = FontWeights.Bold });
        fields.Children.Add(new TextBlock
        {
            Text = auto ? "需付费 Apple Developer 团队的 App Store Connect 团队 API 密钥。当前 Windows 用户登录或每天中午检查，距到期 7 天内尝试续签。只出新 IPA，不安装到设备。"
                : "请使用自己的 P12 和 Apple Developer 中下载的开发或 Ad Hoc 描述文件。IPA 含扩展时，请把各自的描述文件一起选中。",
            Foreground = (Brush)FindResource("Muted"), TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 5, 0, 16)
        });
        if (auto)
        {
            var issuer = new TextBox { MaxLength = 36 };
            var keyId = new TextBox { MaxLength = 10 };
            LabelField("Issuer ID", issuer);
            LabelField("Key ID", keyId);
            var pem = FilePicker("团队 API 私钥（.p8）", "Apple 团队 API 私钥 (*.p8)|*.p8", false);
            if (store.HasApi)
            {
                FieldButton("使用现有密钥开启后台", async () => await Perform(() => { WindowsSchedule.Set(true); return Task.CompletedTask; }), fields);
                FieldButton("关闭后台并移除密钥", async () => await Perform(() => { WindowsSchedule.Set(false); flow.ClearApi(); return Task.CompletedTask; }), fields);
            }
            fields.Children.Add(note); fields.Children.Add(actions);
            FieldButton("验证并开启", async () =>
            {
                var i = issuer.Text; var k = keyId.Text; var p = pem().FirstOrDefault();
                if (p is null) { ShowError("请选择 Apple 团队 API 的 .p8 文件。"); return; }
                await Perform(async () => { await flow.ConfigureApi(i, k, p); WindowsSchedule.Set(true); });
            }, actions, true);
        }
        else
        {
            var cert = FilePicker("签名证书（.p12）", "签名证书 (*.p12;*.pfx)|*.p12;*.pfx", false);
            var password = new PasswordBox { MaxLength = 1024 };
            LabelField("P12 密码（无密码可留空）", password);
            var files = FilePicker("描述文件（.mobileprovision）", "Apple 描述文件 (*.mobileprovision)|*.mobileprovision", true);
            fields.Children.Add(note); fields.Children.Add(actions);
            FieldButton("保存凭据", async () =>
            {
                var c = cert().FirstOrDefault(); var pass = password.Password; var p = files();
                if (c is null) { ShowError("请选择 P12。若只更新描述文件，请使用旁边的选项。"); return; }
                await Perform(() => { flow.ImportCredentials(c, pass, p); return Task.CompletedTask; });
            }, actions, true);
            if (store.HasIdentity) FieldButton("只更新描述文件", async () =>
            {
                var p = files(); await Perform(() => { flow.ReplaceProfiles(p); return Task.CompletedTask; });
            }, actions);
        }
        var cancel = new Button { Content = "取消", IsCancel = true, Margin = new Thickness(0, 0, 7, 5) };
        actions.Children.Add(cancel);
        Closing += (_, e) => { if (busy) e.Cancel = true; };
        PreviewKeyDown += (_, e) => { if (!busy && e.Key == System.Windows.Input.Key.Escape) { e.Handled = true; Close(); } };
    }
    private void LabelField(string text, Control input)
    {
        System.Windows.Automation.AutomationProperties.SetName(input, text);
        fields.Children.Add(new Label { Content = text, Target = input, Padding = new Thickness(0, 0, 0, 4), FontWeight = FontWeights.SemiBold });
        input.Margin = new Thickness(0, 0, 0, 12);
        fields.Children.Add(input);
    }
    private Func<string[]> FilePicker(string title, string filter, bool multiple)
    {
        string[] selected = [];
        var display = new TextBlock { Text = "尚未选择", TextTrimming = TextTrimming.CharacterEllipsis, VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 12, 0), Foreground = (Brush)FindResource("Muted") };
        var select = new Button { Content = multiple ? "选择文件…" : "选择…", MinWidth = 90 };
        DockPanel.SetDock(select, Dock.Right);
        var row = new DockPanel(); row.Children.Add(select); row.Children.Add(display);
        System.Windows.Automation.AutomationProperties.SetName(select, title);
        fields.Children.Add(new Label { Content = title, Target = select, FontWeight = FontWeights.SemiBold, Padding = new Thickness(0, 0, 0, 2) });
        row.Margin = new Thickness(0, 0, 0, 10); fields.Children.Add(row);
        select.Click += (_, _) =>
        {
            var chooser = new OpenFileDialog { Title = title, Filter = filter, Multiselect = multiple };
            if (chooser.ShowDialog(this) != true) return;
            selected = chooser.FileNames;
            display.Text = selected.Length == 1 ? Path.GetFileName(selected[0]) : $"已选择 {selected.Length} 个文件";
            display.ToolTip = string.Join("\n", selected.Select(Path.GetFileName));
        };
        return () => selected;
    }
    private void FieldButton(string label, Func<Task> action, Panel panel, bool primary = false)
    {
        var button = new Button { Content = label, Margin = new Thickness(0, 0, 8, 6) };
        if (primary) { button.Style = (Style)FindResource("Primary"); button.IsDefault = true; }
        if (panel == fields) button.HorizontalAlignment = HorizontalAlignment.Left;
        button.Click += async (_, _) => await action(); panel.Children.Add(button);
    }
    private async Task Perform(Func<Task> task)
    {
        if (busy) return;
        busy = true;
        note.Text = "正在验证，请稍候…"; note.Foreground = (Brush)FindResource("Accent");
        foreach (UIElement child in fields.Children) if (child != note) child.IsEnabled = false;
        try { await Task.Run(task); busy = false; DialogResult = true; }
        catch (Exception ex) { ShowError(Workflow.Explain(ex)); }
        finally
        {
            busy = false;
            foreach (UIElement child in fields.Children) child.IsEnabled = true;
        }
    }
    private void ShowError(string error) { note.Text = error; note.Foreground = (Brush)FindResource("Danger"); }
}
