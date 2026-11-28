using System.Diagnostics;
using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Media;
using Microsoft.Win32;

namespace AutoIPA;

public partial class FreeWindow : Window
{
    private readonly string root = PortableRuntime.FreeRoot;
    private FreeInstall? last;
    private string? selected;
    private bool busy, usbHint;
    public FreeWindow(string? initialFile = null)
    {
        InitializeComponent();
        Loaded += (_, _) => { UpdateUi(); if (FreeBackground.Read() is { } note) Say(note, "Muted"); if (initialFile is not null) SelectIpa(initialFile); };
        Activated += (_, _) => { if (!busy && IsLoaded) UpdateUi(); };
        Closing += (_, e) => { if (busy) e.Cancel = true; };
    }
    private void UpdateUi()
    {
        if (!busy) last = FreeWorkflow.ReadLast(root);
        ResultLabel.Text = last is null ? "还没有签名记录" : string.IsNullOrEmpty(last.Title) ? last.Bundle : last.Title;
        if (last?.ExpiresAt is { } expiry)
            ResultLabel.Text += expiry <= DateTimeOffset.UtcNow ? " · 签名已到期" : $" · 有效期至 {expiry.ToLocalTime():yyyy-MM-dd HH:mm}";
        Install.IsEnabled = !busy && selected is not null;
        Renew.Visibility = last is null ? Visibility.Collapsed : Visibility.Visible;
        Renew.IsEnabled = !busy && last is not null;
        UsbHelp.Visibility = usbHint && !busy ? Visibility.Visible : Visibility.Collapsed;
        var output = FreeWorkflow.SignedFolder(root);
        Outputs.IsEnabled = !busy && Directory.Exists(output) && Directory.EnumerateFiles(output, "*.ipa").Any();
        Pick.IsEnabled = Account.IsEnabled = Paid.IsEnabled = !busy;
        if (!busy)
        {
            AutoRenew.IsChecked = WindowsSchedule.Enabled(free: true);
            AutoRenew.IsEnabled = last is not null || AutoRenew.IsChecked == true;
        }
        else AutoRenew.IsEnabled = false;
    }
    private void Say(string message, string color)
    {
        Feedback.Text = message; Feedback.Foreground = (Brush)FindResource(color);
        UIElementAutomationPeer.FromElement(Feedback)?.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
    }
    private void SelectIpa(string path)
    {
        if (!Path.GetExtension(path).Equals(".ipa", StringComparison.OrdinalIgnoreCase) || !File.Exists(path))
        { Say("请选择一个存在的 .ipa 文件。", "Danger"); return; }
        selected = path;
        Selection.Text = Path.GetFileName(path);
        UpdateUi();
        Say("已选好 IPA，点击“签名并安装”。", "Muted");
    }
    private void Pick_Click(object sender, RoutedEventArgs e)
    {
        var picker = new OpenFileDialog { Title = "选择要安装的 IPA", Filter = "iOS 应用 (*.ipa)|*.ipa" };
        if (picker.ShowDialog(this) == true) SelectIpa(picker.FileName);
    }
    private void DropCard_DragOver(object sender, DragEventArgs e)
    {
        var good = !busy && e.Data.GetData(DataFormats.FileDrop) is string[] { Length: 1 } files
            && Path.GetExtension(files[0]).Equals(".ipa", StringComparison.OrdinalIgnoreCase);
        e.Effects = good ? DragDropEffects.Copy : DragDropEffects.None;
        DropCard.BorderBrush = (Brush)FindResource(good ? "Accent" : "Line"); e.Handled = true;
    }
    private void DropCard_DragLeave(object sender, DragEventArgs e) => DropCard.BorderBrush = (Brush)FindResource("Line");
    private void DropCard_Drop(object sender, DragEventArgs e)
    {
        e.Handled = true; DropCard_DragLeave(sender, e);
        if (!busy && e.Data.GetData(DataFormats.FileDrop) is string[] { Length: 1 } f) SelectIpa(f[0]);
    }
    private void UsbHelp_Click(object sender, RoutedEventArgs e) => Open(() => FreeEngine.OpenPage(FreeEngine.AppleDevices));
    private void Paid_Click(object sender, RoutedEventArgs e) => Open(() => new MainWindow { Owner = this, WindowStartupLocation = WindowStartupLocation.CenterOwner }.ShowDialog());
    private void Outputs_Click(object sender, RoutedEventArgs e) => Open(() => Process.Start(new ProcessStartInfo(FreeWorkflow.SignedFolder(root)) { UseShellExecute = true }));
    private void Open(Action action) { try { action(); } catch (Exception error) { Say(Workflow.Explain(error), "Danger"); } }
    private void AutoRenew_Click(object sender, RoutedEventArgs e) => Open(() =>
    {
        try
        {
            var wanted = AutoRenew.IsChecked == true;
            WindowsSchedule.Set(wanted, free: true);
            if (!wanted) FreeBackground.Clear();
            Say(wanted ? "已开启：登录 Windows 时和每日检查。续签时需要连接同一台 iPhone。" : "已关闭自动续签。", "Muted");
        }
        finally { UpdateUi(); }
    });
    private async void Account_Click(object sender, RoutedEventArgs e) => await Run(null, "Apple 账号已登录。现在可以选择 IPA 签名。");
    private async void Install_Click(object sender, RoutedEventArgs e)
    {
        if (selected is { } file) await Run((flow, progress) => flow.Install(file, progress), "已签名并安装。首次打开请按 iPhone 提示信任开发者或开启开发者模式。");
    }
    private async void Renew_Click(object sender, RoutedEventArgs e) => await Run((flow, progress) => flow.Refresh(progress), "已续签并重新安装。你可以在 iPhone 上检查应用。");
    private async Task Run(Func<FreeWorkflow, IProgress<string>, Task<FreeInstall>>? action, string success)
    {
        if (busy) return;
        busy = true; usbHint = false; UpdateUi();
        Progress.Visibility = SystemParameters.ClientAreaAnimation ? Visibility.Visible : Visibility.Collapsed;
        Say("正在准备…", "Accent");
        var reporter = new Progress<string>(label => { if (busy) Say(label, "Accent"); });
        try
        {
            // Don't ask for an Apple password until this PC can talk to its Apple USB service.
            if (action is not null) await FreeCommands.RequireUsbService();
            var engine = await Task.Run(() => PortableRuntime.Prepare(root, reporter));
            var commands = new FreeCommands(engine);
            if (action is null)
            {
                if (new FreeLoginWindow(this, commands).ShowDialog() == true) Say(success, "Success");
                else Say("未更改登录账号。", "Muted");
                return;
            }
            var flow = new FreeWorkflow(root, commands);
            try { last = await Task.Run(() => action(flow, reporter)); }
            catch (FreeLoginRequired)
            {
                if (new FreeLoginWindow(this, commands).ShowDialog() != true) { Say("已取消登录，未签名。", "Muted"); return; }
                last = await Task.Run(() => action(flow, reporter));
            }
            FreeBackground.Clear();
            Say(success, "Success");
        }
        catch (UsbDriverError error) { usbHint = true; Say(error.Message, "Danger"); }
        catch (Exception error) { Say(Workflow.Explain(error), "Danger"); }
        finally { busy = false; Progress.Visibility = Visibility.Collapsed; UpdateUi(); }
    }
}
