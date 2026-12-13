# menyoolink

Windows 双端 UDP 打洞工具，供一位房主和一位朋友连接 Menyoo 独立服务器。双方需要单独准备联机客户端。仓库仅提供转发工具及说明。

## 编译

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
