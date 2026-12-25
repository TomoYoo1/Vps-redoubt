# vps-redoubt

[English](README.md) | **简体中文**

> 面向 Linux VPS 的只读安全体检工具：22 项检查、百分制评分、每条问题都给出可直接执行的修复建议。

[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](pyproject.toml)
[![Runtime dependencies: 0](https://img.shields.io/badge/runtime%20dependencies-0-brightgreen.svg)](#设计原则)
[![Read-only by design](https://img.shields.io/badge/read--only-by%20design-informational.svg)](#设计原则)

刚租到的 VPS 常常默认允许 root 密码登录 SSH、开启密码认证、没有自动安全更新、也没有防暴力破解。
网上的一键加固脚本能改好这些设置，但**在正连着的服务器上运行会改写 `sshd_config`、防火墙和文件权限的脚本，
正是把人锁在门外的常见原因**。

`vps-redoubt` 反其道而行：**只看，不改**。它检查 SSH 配置、账号与 sudo、主机防火墙、自动更新、文件权限、
内核参数、公网监听端口，以及可选的 TLS 证书，然后给出一个评分和每条问题的具体修复方法。它不修改系统文件、
不重启服务、没有遥测。

```console
$ sudo vps-redoubt audit
vps-redoubt 0.1.0 - read-only security audit
Host: Ubuntu 24.04.1 LTS (Linux 6.8.0-51-generic) | root: /
Score: 70/100 (grade C)
Summary: 14 pass, 2 warn, 4 fail, 2 skip

SSH
  [FAIL] SSH-001  high      SSH root login is disabled
         PermitRootLogin is 'yes': root may log in over SSH with a password.
         Fix: Set `PermitRootLogin no` in /etc/ssh/sshd_config (or a drop-in under
              /etc/ssh/sshd_config.d/), run `sshd -t`, reload sshd, and keep a second
              sudo-capable session open until you confirm you can still log in.
  ...
```

完整示例见 [`examples/sample-report.md`](examples/sample-report.md) 和
[`examples/sample-report.json`](examples/sample-report.json)（由合成的 Ubuntu 24.04 测试环境生成，仅用于展示，
不是真实服务器数据）。

## 检查内容

共 8 大类、22 项只读检查：

| 类别 | 检查 ID（严重级别） | 检查内容 |
| --- | --- | --- |
| **SSH** | SSH-001 (high) | 禁止 root 登录 SSH（解析 `sshd_config` 及 `Include` 引入的 drop-in 配置，按 OpenSSH 的“首次出现的值生效”语义） |
| | SSH-002 (high) | 禁用 SSH 密码认证 |
| | SSH-003 (high) | 禁止空密码 SSH 登录 |
| | SSH-004 (medium) | `MaxAuthTries` 不超过 4 |
| | SSH-005 (low) | 关闭 X11 转发 |
| | SSH-006 (high) | 开启公钥认证 |
| **账号与 sudo** | USER-001 (critical) | 除 root 外不存在 UID 0 的账号 |
| | USER-002 (critical) | `/etc/shadow` 中不存在密码字段为空的账号 |
| | SUDO-001 (high) | `/etc/sudoers` 与 `/etc/sudoers.d` 中不存在 `NOPASSWD` 规则 |
| | AUTH-001 (low) | fail2ban 正在运行（通过 systemd 或 `fail2ban-client` 探测） |
| **主机防火墙** | FW-001 (high) | 存在生效中的主机防火墙（依次探测 ufw、firewalld、nftables、iptables；完全取不到运行状态时才读取 `/etc/ufw/ufw.conf` 静态提示） |
| **自动更新** | UPD-001 (medium) | 已启用无人值守安全更新（APT 系统） |
| | UPD-002 (low) | 没有待重启标记（`/var/run/reboot-required`） |
| **文件权限** | FS-001 (critical) | `/etc/shadow` 不对其他用户可读，也不对同组/其他用户可写 |
| | FS-002 (critical) | `/etc/passwd`、`/etc/group` 不对同组/其他用户可写 |
| | FS-003 (high) | SSH 主机私钥不向同组/其他用户开放 |
| | FS-004 (high) | `authorized_keys` 及其 `.ssh` 目录不被同组/其他用户写入 |
| **内核加固** | SYS-001 (medium) | 已开启 TCP SYN cookies |
| | SYS-002 (low) | 已完整开启地址空间布局随机化（ASLR） |
| **网络暴露** | NET-001 (high) | 公网通配地址上没有高风险服务监听（Redis、MySQL、PostgreSQL、MongoDB、Docker API、Elasticsearch、Memcached、CouchDB、Consul、ZooKeeper） |
| | DOCKER-001 (high) | Docker 守护进程没有以明文 TCP 对外暴露 |
| **TLS 证书** | TLS-001 (medium) | 证书校验通过且剩余有效期不少于 15 天（仅在传入 `--tls HOST[:PORT]` 时检查） |

安装后可随时运行 `vps-redoubt checks` 查看当前版本内置的检查列表。

## 快速开始

环境要求：Python 3.9 及以上，以及一台你想检查的 Linux 主机。建议使用 root 或 `sudo` 运行：读取
`/etc/shadow`、查询 `ufw`、`ss`、`iptables` 需要权限；权限不足时对应检查会标记为 `SKIP`，而不是猜测结果。

工具**没有第三方运行时依赖**，只用 Python 标准库。

### 安装

当前版本从源码安装（尚未发布到 PyPI）：

```bash
git clone https://github.com/TomoYoo1/vps-redoubt.git
cd vps-redoubt
python3 -m pip install --user .
```

也可以用 [pipx](https://pipx.pypa.io/) 安装到独立环境：

```bash
pipx install git+https://github.com/TomoYoo1/vps-redoubt.git
```

什么都不装，直接在源码目录运行：

```bash
PYTHONPATH=src python3 -m vps_redoubt audit
```

### 运行

```bash
sudo vps-redoubt audit
```

如果 `sudo` 提示找不到命令（因为工具装在 `~/.local/bin`，而 sudo 的 `secure_path` 不包含该目录），可以改用：

```bash
sudo env PATH="$PATH" vps-redoubt audit
sudo python3 -m vps_redoubt audit   # 在源码目录中运行
```

拿到结果后，请自己按舒服的顺序逐项修复；修改 SSH 或防火墙设置时，**务必保留另一个已登录的 SSH 会话**。

### 常用选项

| 命令 | 说明 |
| --- | --- |
| `vps-redoubt audit` | 检查本机，只读 |
| `vps-redoubt audit --format text\|markdown\|json` | 输出格式（默认 `text`） |
| `vps-redoubt audit -o report.md` | 把报告写入文件而不是打印到终端 |
| `vps-redoubt audit --tls example.com` | 额外检查域名 TLS 证书（可重复，支持 `host:port`） |
| `vps-redoubt audit --fail-under 80` | 评分低于 80 时返回退出码 1（适合 CI/cron） |
| `vps-redoubt audit --root /mnt/snapshot` | 检查指定的根目录树而不是 `/`（测试用；非实时根目录不会执行运行时探测） |
| `vps-redoubt audit --no-color` | 关闭文本输出中的 ANSI 颜色 |
| `vps-redoubt checks` | 列出全部检查项及其 ID、严重级别、类别 |

`audit` 的退出码：`0` 检查完成（且满足 `--fail-under`）；`1` 评分低于阈值，或设置了阈值但没有任何检查能被评估；
`2` 报告文件写入失败或参数错误。

## 评分规则

每项可评估的检查从满分 **100** 开始扣分：

| 严重级别 | `FAIL` 扣分 | `WARN` 扣分 |
| --- | --- | --- |
| critical | 20 | 10 |
| high | 10 | 5 |
| medium | 5 | 2.5 |
| low | 2 | 1 |
| info | 0 | 0 |

`PASS` 不扣分；`SKIP` 表示无法评估（文件不存在、探测命令不可用、权限不足、未提供 `--tls` 目标），
不计入评分。最终分数四舍五入并下限截断到 0。等级：**A** ≥ 90，**B** ≥ 80，**C** ≥ 70，**D** ≥ 60，**F** < 60。
如果没有任何检查能被评估，JSON 中的分数为 `null`，文本显示 `n/a`，等级为 `N/A`。

评分只是沟通工具，不是安全认证。一个 critical 问题（例如多出一个 UID 0 账号）远比 90 分和 80 分的差别重要。

## 设计原则

- **只读。** 检查只读取文件并执行只读探测命令（`ufw status`、`systemctl is-active`、`nft list ruleset`、
  `iptables -S`、`sysctl -n`、`ss -tulpn`、`fail2ban-client ping`）。工具唯一会写的文件是你用 `-o` 明确指定的报告。
- **零运行时依赖。** 仅使用 Python 3.9+ 标准库，没有需要持续打补丁的第三方包。
- **给证据，不给空结论。** 每条问题都带观察到的事实（例如 `PermitRootLogin is 'yes'`）和具体修复方法。
  工具不会打印 `/etc/shadow` 中的密码哈希，只会列出密码字段为空的账号名。
- **探测不到就跳过，不猜。** 命令不可用或文件读不到时，检查会带着原因标记为 `SKIP`；探测失败绝不被当作
  “某项防护不存在”的证据。
- **无遥测。** 除非传入 `--tls`，工具不会发起任何对外网络连接；传入后也只连接你指定的 TLS 目标以读取证书。
- **用假根目录做测试。** 所有检查都在临时目录树上测试，因此测试套件可以在 Linux、macOS、Windows 上运行而不触碰本机。

## 局限

- **它不会替你做加固。** `vps-redoubt` 只报告，修复由你（或配置管理工具）完成。这是有意为之，所以它不是“一键加固脚本”。
- **SSH 配置解析是静态近似。** 会按 sshd 的规则原地展开 `Include` 且首次出现的值生效，但 `Match` 条件块不纳入全局判断，
  因为其效果取决于登录时的用户和来源地址。
- **防火墙检测是启发式的。** 它检查 ufw、firewalld、nftables、iptables 是否处于生效状态；云厂商安全组或网络层防火墙
  不在视野内。显示“防火墙生效”不代表端口从公网真的可达，而依赖网络层过滤的主机显示“未生效”时也值得人工复核。
- **自动更新检查仅针对 APT。** UPD-001 读取 APT Periodic 配置，RPM 系系统上会跳过；其他更新机制尚未覆盖。
- **权限检查依赖 POSIX 元数据。** 在 Windows 上对假根目录运行时，文件权限类检查会显示为跳过。
- **TLS 检查是可选的在线检查。** `--tls` 从运行体检的机器发起连接，使用系统信任库校验证书链和主机名；当前版本不支持 IPv6 字面量目标。
- **它不是合规扫描器。** 这是一份实用的检查清单，不替代 CIS/DISA/PCI 审计工具，也不检查应用代码、Web 服务器配置、容器镜像或密码强度。

## 开发与测试

```bash
# 直接在源码目录运行测试（无需安装）
PYTHONPATH=src python3 -m unittest discover -s tests -t . -v

# 或者以可编辑模式安装
python3 -m pip install -e .
vps-redoubt checks
```

测试只使用标准库 `unittest`。CI 在 Ubuntu（Python 3.9–3.13）、Windows 与 macOS（Python 3.12）上运行测试。
如何新增检查见 [CONTRIBUTING.md](CONTRIBUTING.md)，漏洞报告方式见 [SECURITY.md](SECURITY.md)。

```text
src/vps_redoubt/
  cli.py          命令行入口
  audit.py        运行检查注册表并生成结果
  checks/         按类别拆分的检查模块，各自导出 CHECKS
  parsers.py      sshd_config、passwd、shadow、sudoers、sysctl、APT 的纯文本解析器
  scoring.py      严重级别权重、评分与等级
  report.py       text / Markdown / JSON 渲染
  context.py      根目录树文件读取与受保护的只读探测
tests/            基于合成主机目录树的单元测试与端到端测试
examples/         示例报告（合成主机，非真实服务器）
```

## 路线图

只列小而实的计划，不承诺日期：

- 更多检查：Docker socket 权限、`auditd` 是否启用、systemd unit 加固、更多 `sysctl` 键。
- 基线对比：比较两次 JSON 报告，展示两次体检之间的变化。
- 更多语言的文档与报告示例（欢迎贡献）。
- 等 CLI 和报告格式稳定后发布到 PyPI。

## 项目来源说明

`vps-redoubt` 是原创项目，不是 fork。它在人的主导下借助 AI 结对编程开发，测试套件和 CI 是每次改动的契约。
特别欢迎针对检查逻辑本身的 issue 和评审意见：错误的判定就是 bug。

## 许可证

[MIT](LICENSE) © 2026 vps-redoubt contributors
