# AutoIPA · Windows 单文件免费签名

**日常只需要一个 AutoIPA.exe。** 不用解压、不用安装 iPASide、Python 或 .NET。程序内置免费签名引擎，第一次使用时在当前用户目录准备组件，不需要管理员权限，也不会自动安装驱动。

**[从 GitHub Releases 下载 AutoIPA.exe](https://github.com/luvcamor/AutoIPA/releases/latest)**

## 开始使用

1. 双击 **AutoIPA.exe**，用 USB 数据线接上 iPhone，在 iPhone 上解锁并信任电脑。
2. 拖入你可安装、未加密的 IPA，点 **签名并安装**。第一次按弹窗登录普通 Apple 账号，需要时填 Apple 发来的 6 位验证码；登录完成会继续安装。不需要付费开发者会员、P12 或 API 密钥。
3. 首次打开应用时，根据 iPhone 提示信任开发者或开启开发者模式。以后在同一台电脑和 iPhone 上点一次即可；Apple 会话失效时才需要再登录。

如果 Windows 已经有 Apple 的 iPhone USB 驱动，**不需要再安装任何东西**。连接服务缺失或未启动时才显示 **获取 Apple Devices**，先试换一根数据线、重新插拔并解锁手机；如这台电脑从未装过 Apple USB 驱动，则需从 Microsoft Store 获取 Apple Devices，已有可用 iTunes 驱动也可以。

## 续签

- 成功安装后，勾选主窗口的 **自动续签**，不用打开其他软件的设置。AutoIPA 在当前 Windows 用户登录时和每天中午检查上次安装的应用；距描述文件到期约 2 天内（也包括已过期）会尝试重新签名并安装。电脑需要运行，Apple 会话有效，同一台 iPhone 必须通过 USB 可连接。不想让程序后台运行时取消勾选。
- 已经到期或想马上处理时，接回原 iPhone，点 **立即续签**。免费签名描述文件从签发起有效 7 天，每台设备最多安装 3 个此类应用；不会得到永久签名。此版跟踪最近一次成功安装的应用。
- 免费模式默认移除应用扩展及 Watch 附件。只支持有权签名、未加密的 IPA；如果应用依赖这些组件或 Apple 限制的特殊权限，可能无法完整使用。不要删除程序保留的 IPA 副本，否则续签失去来源。移动 EXE 后，如果设置过自动续签，应取消勾选再重新开启。

## 凭据和文件

账号密码和验证码仅用于完成本次登录，由匿名本机管道传给内置引擎，不放进命令行、日志或配置文件。内置引擎会在当前 Windows 用户的 AutoIPA 数据目录里保存登录会话、Apple 颁发的签名材料以及续签记录（按上游格式）；不要分享该目录。主窗口 **更多选项 → 打开签名成品** 可以查看手动签名/续签的成品；源文件不改动。想移除程序时先取消自动续签，再删除 EXE；如不需要会话、缓存和成品，可再删除 %LOCALAPPDATA%\AutoIPA\Free。

**更多选项 → P12 模式** 是自备证书的旧流程，与普通账号免费签名无关，也不用配置。单文件同时保留 zsign 作为 P12 模式的内置引擎。

## 构建与验证

源码目录为 src/AutoIPA。使用 Windows x64、.NET 10 SDK 和 PowerShell 7，在项目根目录执行 dotnet run --project tests/AutoIPA.Tests -c Release，然后执行 pwsh -File scripts/package-one.ps1。发布结果：artifacts/AutoIPA-OneClick/AutoIPA.exe。

单文件从校验过的 [iPASide v1.2.17 发布包](https://github.com/pwnapplehat/iPASide/releases/tag/v1.2.17) 提取 Python 引擎，不启动第三方安装程序；不包含 iPASide 的图形界面或安装器。上游许可证和对应源码随引擎保留，准备引擎后位于 %LOCALAPPDATA%\AutoIPA\Free\R\v1217\Licenses。P12 模式的 zsign 为 [v1.1.3 官方发布](https://github.com/zhlynn/zsign/releases/tag/v1.1.3)。

参考：[Apple 免费 Personal Team 限制](https://developer.apple.com/help/account/basics/about-your-developer-account) · [Apple Devices](https://apps.microsoft.com/detail/9np83lwlpz9k)。

验证边界：Windows 本地打包测试、内置原版引擎的离线命令、模拟 Apple 登录和验证码、模拟过期续签、P12 本地签名及任务注册验证；未连接真实 iPhone 或登录真实 Apple 账号进行端到端安装。
