# postfix.sh

交互式、傻瓜式的「只发不收」邮件中继脚本：Postfix + OpenDKIM（Debian / Ubuntu）。

适用场景：服务器 A 封了出站 25 端口、发不了邮件；另一台 VPS B 能发。在 B 上运行本脚本，A 通过 WireGuard 隧道把邮件交给 B，由 B 投递出去，比如投到 Cloudflare Email Routing，再由它转发到你的邮箱。

```
服务器 A ──WireGuard──▶ VPS B：Postfix（只监听隧道地址）──25 端口──▶ Cloudflare Email Routing ──▶ 你的邮箱
```

- **只发不收、不做开放中继**：只接受指定隧道 IP 的连接，只发往白名单里的收件地址，发件人只能是 `xxx@发信域名`。就算 A 被入侵，B 也不会被拿去发垃圾邮件
- **不暴露端口**：25 端口只监听隧道地址和 127.0.0.1，公网上看不到
- **DKIM 签名**：脚本列出要添加的 SPF / DKIM / DMARC 记录，并检查它们是否生效
  - Cloudflare Email Routing 会拒收 SPF 和 DKIM 都没通过的邮件（2025-07 起）
- **自带重试**：对方暂时拒收时，Postfix 会自动重试，最多 1 天。A 只需把邮件交给 B，交接通常几毫秒就完成
- 1 核 512MB 的小机器就够用：Postfix + OpenDKIM 常驻内存约 40MB
- 在 Debian 12 / 13、Ubuntu 24.04 上测试过

## 准备

1. **B 的出站 25 端口能用**。脚本会先自动检测。
2. **A 和 B 能通过 WireGuard 直接互通**。可以用 [wg.sh](https://github.com/DarkJimiHole/wg) 组网。
   - 注意：wg.sh 的两个「客户端」之间默认不互通，所以 A 和 B 其中一台要做**服务端**。
   - 已经有一个 wg 网络、A 和 B 都是它的客户端的话，最简单的办法是：在 B 上用 wg.sh 再「安装服务端」建一个新网络（会自动用 `wg1`、`10.77.77.0/24` 这样不冲突的接口和网段），A 作为客户端加入这个新网络。
3. **一个托管在 Cloudflare 的域名**，并已开启 Email Routing、建好转发地址（例如 `alert@example.com` → 你的邮箱）。
4. 准备一个专门用来发信的子域名，例如 `notify.example.com`，用作发件人域名。

## 安装

在 B 上运行：

```bash
curl -fsSL https://raw.githubusercontent.com/DarkJimiHole/postfix/main/postfix.sh -o postfix.sh && sudo bash postfix.sh
```

```
postfix.sh 1.0.0 - 只发不收的邮件中继（Postfix + OpenDKIM）
  1) 安装 / 重新配置
  2) 显示要添加的 DNS 记录
  3) 检查 DNS 记录和 IP 黑名单
  4) 发送测试邮件
  5) 查看状态（队列、最近投递）
  6) 修改允许的客户端 IP
  7) 修改收件人白名单
  8) 显示在发信服务器上的测试命令
  9) 卸载
  0) 退出
```

选 **1**，按提示操作即可：

| 提示 | 填什么 |
|---|---|
| 本机公网 IPv4 | 自动检测，直接回车 |
| 发信域名 | `notify.example.com` |
| 监听地址 | 选 WireGuard 隧道地址，例如 `10.77.77.1`（会自动列出） |
| 客户端 IP | A 的隧道地址，例如 `10.77.77.2`（默认填好 WireGuard 对端） |
| 收件地址 | Cloudflare 里建的转发地址，例如 `alert@example.com` |

## 添加 DNS 记录

装完后，脚本会列出要在 Cloudflare 里添加的记录。随时可以用 **2** 再看一遍：

| 类型 | 名称 | 内容 |
|---|---|---|
| A | `notify.example.com` | B 的公网 IP（**代理状态：仅 DNS，灰云**） |
| TXT | `notify.example.com` | `v=spf1 ip4:B的IP -all` |
| TXT | `mail._domainkey.notify.example.com` | `v=DKIM1; k=rsa; p=…`（脚本给出） |
| TXT | `_dmarc.notify.example.com` | `v=DMARC1; p=none` |
| PTR | B 的 IP → `notify.example.com` | 在 VPS 商控制台设置反向解析（设不了也能发） |

添加后用 **3** 检查。SPF 和 DKIM 至少要有一项通过，否则 Cloudflare 会拒收。

## 测试

1. 在 B 上选 **4 发送测试邮件**。脚本会等待投递结果，并显示是否成功、是否已加 DKIM 签名。
2. 在 A 上测试：用 **8** 显示可以复制运行的命令（curl 或 python3），例如：

   ```bash
   printf 'From: sniper@notify.example.com\r\nTo: alert@example.com\r\nSubject: test\r\n\r\nhello\r\n' \
     | curl -sS --max-time 20 smtp://10.77.77.1:25 --mail-from sniper@notify.example.com --mail-rcpt alert@example.com -T - && echo OK
   ```

3. 回到 B，用 **5 查看状态**，可以看到最近的投递结果和被拒收的连接。

## 在程序里调用

对 A 上的程序来说，B 就是一台不需要认证、不需要 TLS 的 SMTP 服务器：地址是 B 的隧道 IP，端口 25。

```python
import smtplib
from email.message import EmailMessage

m = EmailMessage()
m["From"] = "WHMCS Sniper <sniper@notify.example.com>"   # 信头 From 也必须是 @发信域名
m["To"] = "alert@example.com"
m["Subject"] = "抢购成功"
m.set_content("……")
with smtplib.SMTP("10.77.77.1", 25, timeout=10) as s:
    s.send_message(m)
```

- B 返回 250 就表示邮件已进入它的队列，之后的重试由 B 负责。连不上或超时（A 连 B 这一步）才需要 A 自己重试。
- `Message-ID` 和 `Date` 没填的话，B 会自动补上。

## 安全设计

| 限制 | 实现 |
|---|---|
| 只有指定的服务器能连 | Postfix 只监听隧道地址和 127.0.0.1；`mynetworks` 只包含填写的客户端 IP，其他 IP 一连上就被拒绝；ufw / firewalld 开着的话，也只对这些 IP 放行 |
| 只能发往白名单 | `check_recipient_access`，其他收件人返回 554 |
| 发件人只能是 @发信域名 | 信封发件人用正则表检查；信头 `From` 用 `header_checks` 检查。这样 DKIM 和 DMARC 能对齐，也没法冒充别人 |
| 防止刷屏 | 每个客户端每分钟最多 30 封、60 次连接；单封邮件最大 1MB |
| 不长期堆积 | 队列最长保留 1 天。通知邮件过了 1 天已没有意义，被退回的邮件会投到本机 root 的邮箱 |

## 改了哪些文件

| 文件 | 作用 |
|---|---|
| `/etc/postfix/main.cf`、`master.cf` | 通过 `postconf` 修改。安装前本机已有 Postfix 的话，原配置会备份到 `/etc/postfix.bak-postfix-sh-时间` |
| `/etc/postfix/postfix-sh-*` | 收件人白名单、发件人规则、信头检查 |
| `/etc/opendkim.conf`、`/etc/opendkim/keys/域名/` | DKIM 配置和私钥（私钥不离开本机） |
| `/etc/postfix-sh/` | 本脚本的状态（配置、客户端、收件人、防火墙规则） |
| `/etc/systemd/system/postfix*.service.d/postfix-sh.conf` | 让 Postfix 在 OpenDKIM 和 WireGuard 之后启动 |
| `/etc/sysctl.d/90-postfix-sh.conf` | `net.ipv4.ip_nonlocal_bind=1`：隧道还没起来时，Postfix 也能绑定隧道地址 |
| `/var/log/postfix.log` | Postfix 日志，每周轮转 |

## 常见问题

- **提示连不上外面的 25 端口**：B 也封了出站 25，需要换一台 VPS，或者找厂商开通。
- **测试邮件显示 bounced，原因里有 SPF / DKIM / 5.7.x**：DNS 记录还没生效或填错了，用 **3** 检查。
- **投递成功但没收到**：先看目标邮箱的垃圾箱；再查看原始邮件，`Authentication-Results` 里应当有 `spf=pass`、`dkim=pass`。
- **A 连不上 B 的 25 端口**：
  - 先在 A 上 `ping B的隧道IP`，确认 WireGuard 是通的；
  - 再用 **5** 看「最近拒收的连接」：`Client host rejected` 表示 A 的 IP 不在客户端列表里，用 **6** 添加。
- **换了发信域名**：会生成新的 DKIM 密钥，DNS 记录要按新域名重新添加。
