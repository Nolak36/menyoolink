# menyoolink

Windows 双端 UDP 打洞工具，供一位房主和一位朋友连接 Menyoo 独立服务器。双方需要单独准备联机客户端。仓库仅提供转发工具及说明。

## C++ 图形界面版（Windows x64）

在安装了 Visual Studio 2022 Community 和 C++ 桌面开发组件的电脑上，运行 [cpp/build.cmd](cpp/build.cmd)，然后打开生成的 `cpp\MenyooLinkUI.exe`。其他 VS 版本请先调整脚本中的 vcvars64.bat 路径。

双方先关闭旧版工具，再按[图形版使用说明](cpp/使用说明.txt)互换连接码。界面显示认证状态和收发包计数。工具仅在收到同一 IP 的新认证包后更新对端端口，不提供中继。

在 cpp 目录运行 `MenyooLinkUI.exe --test` 可检查认证和本机 UDP 往返。用 PowerShell 7 运行 `.\looptest.ps1` 可模拟双端转发。两项测试都不验证跨公网连通性。

## C# 命令行版编译

在仓库目录打开 Windows PowerShell，使用 .NET Framework 4.x 自带的 C# 编译器。

```powershell
& "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /codepage:65001 /out:MenyooLink.exe Link.cs
.\MenyooLink.exe test
.\MenyooLink.exe probe
```

test 在本机验证 UDP 往返，probe 使用 Google STUN 查询公网映射。两项测试均不保证跨网直连成功。

## 联机

1. 房主先启动 UDP 27025 服务器。仅通过此工具联机时，建议绑定到 `127.0.0.1:27025`、关闭公开列表并设置密码。
2. 双方运行 MenyooLink.exe，房主选 1，朋友选 2。私下交换本次连接码，粘贴对方的码并回车。
3. 双方均收到认证包后，在联机客户端的 Join by Code 中，朋友填写 `127.0.0.1:27026`，房主填写 `127.0.0.1:27025`。
4. 联机期间保持工具运行。重新启动后需要交换新码。

连接码包含公网地址和随机密钥材料，请勿公开。转发层提供消息认证和防重放，不加密内容。部分 NAT 或防火墙环境无法直连，工具不提供中继。
