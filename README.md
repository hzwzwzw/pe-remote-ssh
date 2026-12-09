# pe-remote-ssh

面向局域网系统维修场景的 **WinPE 远程 SSH 维护与一次性密钥调度工具**。

当待维修机器进入 WinPE 环境后，受控端自动连接指定 Wi-Fi、向局域网服务端申请 24 小时一次性 SSH 密钥并启动内置的 `pwsh` SSH/SCP 服务；工程师在工作机网页上一键占用设备后，直接复制生成的 Prompt 交给本地 AI Agent（如 Claude Code / Codex / OpenCode / Goose 等）即可通过 SSH 接管排障。

> **已实测兼容**：受控端已在 **FirPE 2.0.3**（搭配便携版 PowerShell 7 `pwsh`）实测可用；服务端已在 **ImmortalWrt 24.10（ARM64 路由器）** 实测稳定运行。

---

## 一、架构设计

整个系统分为 **受控端（`pe-agent`）** 与 **服务端（`pe-server`）** 两个零依赖 Go 单文件二进制，完全运行在局域网内（前端页面内嵌至二进制，无外部 CDN 依赖）：

```text
┌─────────────────────────┐          1. 连 Wi-Fi + 注册设备           ┌───────────────────────────────┐
│  待维修机器 (WinPE)      │ ───────────────────────────────────────▶ │  局域网服务端 (pe-server)      │
│  pe-agent.exe           │ ◀─────────────────────────────────────── │  路由器 / 内网服务器 Web 调度台  │
│  - 原生 wlanapi.dll 连网 │        2. 返回 24h 一次性 Ed25519 公钥     │  - 生成 24h 一次性公私钥        │
│  - 写入 authorized_keys  │                                         │  - 网页展示未占用设备           │
│  - 内置 pwsh SSH/SCP     │                                         │  - 点击连接后原子占用并销毁记录  │
│  - 新连接提醒 (按 IP 去重)│                                         └──────────────┬────────────────┘
└────────────▲────────────┘                                                         │
             │                                                                      │ 3. 工程师点击「连接」
             │ 4. 工作机 / AI Agent 下载私钥并 SSH + SCP 接管排障                     │    获取 IP / 私钥链接 /
             │    (pwsh UTF-8 交互 + 原生 SFTP & Legacy SCP)                         │    SSH 命令 / Agent Prompt
             │                                                                      ▼
             │                                                       ┌───────────────────────────────┐
             └───────────────────────────────────────────────────────│  工程师工作机 + 本地 AI Agent  │
                                                                     └───────────────────────────────┘
```

### 为什么这样设计？

1. **不在 PE 里跑重型 AI Agent**：PE 内存与运行库极度受限，让 PE 只跑一个 ~8.6 MB 的纯 Go 静态二进制，重型 AI Agent 留在工程师自己的主力工作机上通过 SSH 远程控制。
2. **彻底避开 WinPE 两大经典坑**：
   * **绕过 Win32-OpenSSH 的 `SYSTEM` 账户与 ACL 权限坑**：内置 Go SSH Server 直接读取 `authorized_keys`，同时原生支持 **SFTP 子系统（适配新版 `scp`）** 与 **传统 SCP 协议（适配 `scp -O`）**，PE 内无需安装 OpenSSH 或 `scp.exe`。
   * **绕过精简 PE 缺失 `wlancfg.dll` 的 `netsh` 报错**：优先直接调用 Windows 原生 **`wlanapi.dll`**（`WlanOpenHandle` / `WlanSetProfile` / `WlanConnect`）连接 Wi-Fi，兼容 FirPE 等保留了 `Wlansvc` 但裁剪掉 `netsh` 插件的 PE。
3. **专为中文 WinPE + AI Agent 优化**：
   * `exec` 命令采用 UTF-16LE `-EncodedCommand` 传递，避免复杂引号转义问题；
   * 自动处理中文 WinPE（CP936）下 `ipconfig` / `diskpart` / `dism` 与 `pwsh` 的 GBK/UTF-8 编码转换，SSH 侧输出始终为干净 UTF-8；
   * 按工作机 IP 对新连接提醒做去重（默认 `once_per_ip: true`）并防弹窗叠加，避免 AI Agent 连续 `ssh exec` 导致弹窗刷屏。
4. **一次性凭据与并发防冲突**：
   * 公私钥 24 小时自动过期清除；
   * 多台工作机同时点击连接同一设备时，服务端加锁保证仅 1 台抢占成功，设备随即从公共网页列表移除，且支持随时手动彻底销毁私钥下载链接。

---

## 二、快速部署

可直接从 [Releases](../../releases) 下载对应平台的预编译单文件，或按第三节自行编译。

### 1. 部署服务端（`pe-server`）

#### 方式 A：普通 Linux / Windows 内网服务器
复制 [configs/server.example.yaml](configs/server.example.yaml) 为 `server.yaml` 并按需修改监听地址：

```yaml
listen_addr: "192.168.1.10:8080"   # 建议绑定内网 IP，避免暴露到公网
public_base_url: ""                # 留空则自动根据浏览器访问的 Host 生成
key_ttl_hours: 24
state_file: "data/state.json"
```

启动服务端：

```bash
./pe-server-linux-amd64 -config server.yaml
```

#### 方式 B：部署在 OpenWrt / ImmortalWrt 路由器（ARM64 示例，仅监听内网）

```sh
mkdir -p /opt/pe-remote-ssh/data && chmod 700 /opt/pe-remote-ssh/data
# 上传 pe-server-linux-arm64 到 /opt/pe-remote-ssh/pe-server 并 chmod +x

cat > /opt/pe-remote-ssh/server.yaml <<'EOF'
listen_addr: "10.10.10.1:1999"
public_base_url: "http://10.10.10.1:1999"
key_ttl_hours: 24
state_file: "/opt/pe-remote-ssh/data/state.json"
cleanup_interval_seconds: 60
online_timeout_seconds: 90
EOF

cat > /etc/init.d/pe-remote-ssh <<'EOF'
#!/bin/sh /etc/rc.common
START=99
STOP=10
USE_PROCD=1
start_service() {
    procd_open_instance
    procd_set_param command /opt/pe-remote-ssh/pe-server -config /opt/pe-remote-ssh/server.yaml
    procd_set_param respawn 3600 5 0
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}
EOF

chmod +x /etc/init.d/pe-remote-ssh
/etc/init.d/pe-remote-ssh enable
/etc/init.d/pe-remote-ssh start
```

---

### 2. 部署受控端（WinPE / FirPE 2.0.3）

1. **准备目录**（建议直接放在维护 U 盘上，避免占满 PE 的 `X:` 内存盘）：
   ```text
   U盘\pe-remote-ssh\
   ├── pe-agent-windows-amd64.exe
   ├── agent.yaml
   └── pwsh\                   # 可选：放入便携版 PowerShell 7（解压即用，自动识别）
       └── pwsh.exe
   ```
   > **关于 PE 内添加 `pwsh`（FirPE 2.0.3 实测）**：
   > 很多精简 PE（含 FirPE 2.0.3）默认不含 PowerShell。只需到 [PowerShell Releases](https://github.com/PowerShell/PowerShell/releases) 下载 `PowerShell-7.x.x-win-x64.zip` 解压到上述 `pwsh\` 目录，`pe-agent` 启动时会自动优先识别 `.\pwsh\pwsh.exe`，无需重封 `boot.wim`。
   > 若部分极简 PE 运行 `pwsh` 提示缺少 ICU/VC++ 运行库，可从正常 Windows 的 `System32` 拷贝 `icu.dll`、`icuin.dll`、`icuuc.dll`、`vcruntime140.dll` 到 `pwsh\` 目录，或启动前设置 `set DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1`。

2. **编辑 `agent.yaml`**（参考 [configs/agent.example.yaml](configs/agent.example.yaml)）：
   ```yaml
   server_url: "http://10.10.10.1:1999"

   wifi:
     enabled: true
     ssid: "Repair-LAN-5G"
     password: "your-wifi-password"
     auth: "WPA2PSK"
     cipher: "AES"
     timeout_seconds: 30

   ssh:
     listen_addr: "0.0.0.0:22"
     username: "peadmin"
     shell: ""                     # 留空自动探测 .\pwsh\pwsh.exe -> PATH -> powershell -> cmd
     authorized_keys_path: "authorized_keys"
     disable_winpe_firewall: true  # 自动放行 PE 防火墙

   notify:
     console_beep: true
     windows_popup: true
     once_per_ip: true             # 同一工作机 IP 仅首次连接弹窗，防止 Agent 频繁执行命令刷屏
     cooldown_seconds: 300
   ```

3. **启动受控端**：进入 PE 后双击 `pe-agent-windows-amd64.exe`，或在 PE 启动脚本（如 `startnet.cmd` / FirPE 外置自启脚本）中拉起。

---

### 3. 工程师工作机使用流程

1. 浏览器访问局域网调度台（例如 `http://10.10.10.1:1999`）。
2. 在「待连接设备」列表中找到对应待维修机器，点击 **「连接」** 确认占用（设备随即便从公共列表中销毁）。
3. 在弹出的凭据面板中，直接点击 **「复制 Prompt」** 粘贴给本地 AI Agent，或点击 **「下载私钥」** + **「复制命令」** 手动 SSH/SCP 连接。
4. 确认私钥已下载完成后，可点击右上角 **「销毁私钥」** 立即清除服务端下载链接。

---

## 三、本地构建与测试

需要 Go 1.22+：

```bash
# 运行全部单元测试与端到端集成测试（含并发抢占、SFTP/Legacy SCP、过期校验、连接提醒去重）
make test

# 交叉编译全部平台单文件二进制到 dist/
make all
```

编译产物位于 `dist/`：
* `pe-agent-windows-amd64.exe`：WinPE / Windows 受控端
* `pe-agent-linux-amd64`：Linux / TinyLinux 受控端
* `pe-server-linux-amd64`：Linux x86_64 服务端
* `pe-server-linux-arm64`：Linux ARM64 服务端（适用于 ARM64 软路由/OpenWrt/ImmortalWrt）
* `pe-server-windows-amd64.exe`：Windows 服务端

---

## License

[MIT](LICENSE)
