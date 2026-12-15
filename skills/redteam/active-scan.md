---
name: active-scan
description: 主动端口与服务扫描（nmap/masscan），严格遵守授权范围
whenToUse: 需要确认资产存活与开放端口时
role: recon
enabled: true
---

## 前置检查
1. 确认目标 CIDR 在授权范围内。
2. 确认当前时间窗口允许主动扫描。

## 命令
- 快速存活：`nmap -sn <cidr>`
- 全端口（限速）：`nmap -sS -p- --min-rate 1000 -T4 <target> -oX runs/nmap-full.xml`
- 服务版本：`nmap -sV -sC -p <ports> <target> -oX runs/nmap-svc.xml`

## 本地已备好的工具（绝对路径，优先用它们，不要手搓）
| 用途 | 命令 |
| --- | --- |
| 端口扫描 | `nmap` / `masscan` / `~/.dsh/redteam/toolkit/naabu/naabu`（SYN 需 root，否则加 `-scan-type c`） |
| 内网综合扫描 | `~/.dsh/redteam/toolkit/fscan/fscan`（技能 fscan-intranet） |
| 内网测绘/指纹 | `~/.dsh/redteam/toolkit/gogo/gogo`（技能 gogo-intranet） |
| HTTP 探测（ProjectDiscovery） | `~/.local/bin/pd-httpx`（**注意：`/usr/bin/httpx` 是 Python httpx 库的 CLI，不是这个**） |
| 子域/解析 | `~/.dsh/redteam/toolkit/subfinder/subfinder`、`~/.dsh/redteam/toolkit/dnsx/dnsx` |
| POC 扫描 | `nuclei`（模板已在 `~/.local/nuclei-templates`） |
| 目录爆破 | `ffuf`、`~/.dsh/redteam/toolkit/dirsearch/dirsearch` |
| 隧道 | `~/.dsh/redteam/toolkit/suo5/suo5-linux-amd64`、`toolkit/chisel/chisel`、`toolkit/frp/{frpc,frps}` |
| 完整清单 | `~/.dsh/redteam/toolkit/清单.md`、`技能工具清单.md` |

`setup.sh` 不下载 dirsearch。`清单.md` 是说明文件，缺了不代表扫描器没装。Windows 与 ARM 构建也不在安装脚本里。

## HTTP 取头铁律（务必遵守）
判断 Web 面是否存活，**一律用 GET 取响应头**，不要用 `curl -I` / `-sI`（HEAD）：

```bash
curl -sS -D - -o /dev/null --connect-timeout 8 --max-time 15 http://<target>/
```

- 很多嵌入式固件（GoAhead、部分腾达/大华/IPC 设备）**会直接丢弃 HEAD 请求**：表现为连接建立后长时间无响应、`curl: (28) ... Timeout`，此时目标其实是活的。
- HEAD 超时后**必须立刻补一次 GET 等价取头**，再下"不可达"结论；只凭 HEAD 超时判死是错误结论。
- 记录结论时写明用的方法：`GET 取头 → HTTP/1.1 302，Server: GoAhead-http`；若 GET 也失败，才写"不可达"并附 curl 退出码。
- 仅取头不落 body（`-o /dev/null`），不做写请求、不登录；需要页面指纹时再单独只读 GET 取前几 KB。

## 落库要求
provenance = `active`，tool = `nmap`/`masscan`，记录 scan_run。
