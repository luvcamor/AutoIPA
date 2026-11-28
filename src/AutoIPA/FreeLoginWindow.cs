using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace AutoIPA;

internal sealed class FreeLoginWindow : Window
{
    private readonly TextBox email = new() { MaxLength = 255 };
    private readonly PasswordBox password = new() { MaxLength = 1024 };
    private readonly TextBox code = new() { MaxLength = 6 };
    private readonly TextBlock message = new() { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 4, 0, 11) };
    private readonly Button submit = new() { Content = "登录", IsDefault = true, Margin = new Thickness(0, 0, 8, 0) };
    private readonly Button back = new() { Content = "取消", Margin = new Thickness(0, 0, 8, 0) };
    private readonly Button restart = new() { Content = "重新获取验证码", Visibility = Visibility.Collapsed, Margin = new Thickness(0, 0, 8, 0) };
    private readonly StackPanel codeRow = new() { Visibility = Visibility.Collapsed };
    private bool verifying, busy;
    internal FreeLoginWindow(Window owner, FreeCommands commands)
    {
        Owner = owner;
        Style = (Style)Application.Current.FindResource(typeof(Window));
        Icon = owner.Icon;
        Title = "登录 Apple 账号 · AutoIPA";
        Width = 550; MaxWidth = SystemParameters.WorkArea.Width; MaxHeight = SystemParameters.WorkArea.Height - 35;
        SizeToContent = SizeToContent.Height; ResizeMode = ResizeMode.NoResize; ShowInTaskbar = false;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        var panel = new StackPanel { Margin = new Thickness(25, 20, 25, 18) };
        Content = new ScrollViewer { Content = panel, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        panel.Children.Add(new TextBlock { Text = "登录 Apple 账号", FontSize = 26, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 9) });
        panel.Children.Add(new TextBlock { Text = "用普通 Apple 账号登录即可。AutoIPA 不保存账号密码或验证码；内置组件会保留本机登录会话，用于下次签名。", Foreground = (Brush)FindResource("Muted"), Margin = new Thickness(0, 0, 0, 14), TextWrapping = TextWrapping.Wrap });
        Add(panel, "Apple 账号邮箱或手机号", email);
        Add(panel, "Apple 账号密码", password);
        Add(codeRow, "6 位验证码", code); panel.Children.Add(codeRow);
        panel.Children.Add(message);
        var row = new WrapPanel(); panel.Children.Add(row);
        submit.Style = (Style)FindResource("Primary");
        row.Children.Add(submit); row.Children.Add(back); row.Children.Add(restart);
        Loaded += (_, _) => email.Focus();
        Closed += (_, _) => { password.Clear(); code.Clear(); };
        Closing += (_, e) => { if (busy) e.Cancel = true; };
        back.Click += (_, _) => Close();
        restart.Click += (_, _) => { SetVerify(false); Say("请点登录，等待 Apple 发送新的验证码。", "Muted"); };
        submit.Click += async (_, _) =>
        {
            if (busy) return;
            var account = email.Text.Trim(); var secret = password.Password; var otp = verifying ? code.Text.Trim() : null;
            if (account.Length == 0 || secret.Length == 0) { Say("请输入 Apple 账号和密码。", "Danger"); return; }
            if (verifying && (otp?.Length != 6 || otp.Any(c => c is < '0' or > '9'))) { Say("请输入 6 位数字验证码。", "Danger"); return; }
            SetBusy(true);
            Say("正在连接 Apple，请稍候…", "Accent");
            try
            {
                if (await commands.Login(account, secret, otp)) { busy = false; DialogResult = true; }
                else { SetVerify(true); Say("请输入 Apple 发到受信任设备或手机号的验证码。", "Muted"); }
            }
            catch (Exception error) { Say(Workflow.Explain(error), "Danger"); }
            finally { SetBusy(false); if (verifying && IsLoaded) code.Focus(); }
        };
    }
    private static void Add(Panel parent, string label, Control field)
    {
        System.Windows.Automation.AutomationProperties.SetName(field, label);
        parent.Children.Add(new Label { Content = label, Target = field, FontWeight = FontWeights.SemiBold, Padding = new Thickness(0, 0, 0, 4) });
        field.Margin = new Thickness(0, 0, 0, 11); parent.Children.Add(field);
    }
    private void SetVerify(bool value)
    {
        verifying = value; code.Clear();
        codeRow.Visibility = restart.Visibility = value ? Visibility.Visible : Visibility.Collapsed;
        submit.Content = value ? "验证并继续" : "登录";
        SetBusy(busy);
    }
    private void SetBusy(bool value)
    {
        busy = value; submit.IsEnabled = back.IsEnabled = restart.IsEnabled = !value;
        email.IsEnabled = password.IsEnabled = !value && !verifying; code.IsEnabled = !value;
    }
    private void Say(string text, string token) { message.Text = text; message.Foreground = (Brush)FindResource(token); }
}
