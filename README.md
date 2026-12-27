# TinyFlow

轻量级双向网络性能测试工具。单个静态可执行文件，同一程序通过参数区分服务端和客户端，适合在低配置 VPS 之间测试 TCP 吞吐。

- 单文件、musl 全静态链接，不依赖任何系统库，Alpine / Debian / Ubuntu 及其他 Linux 发行版直接运行
- 提供 amd64 与 arm64 两个版本，体积约 96 KB / 115 KB
- 单线程 epoll 事件循环 + 非阻塞 Socket + 固定大小内存缓冲区，运行时常驻内存约 0.5 MB
- 测试数据在内存中生成、发送，接收端用 `MSG_TRUNC` 直接丢弃，不写任何文件
- 四种测试模式：单向上传、单向下载、TCP 全双工、双向同时传输
- 令牌桶限速：上传、下载独立限速 + 总带宽限制；服务端可对每个会话设上限
- 测试时长、最大流量、IPv4/IPv6、本地出口地址/网卡、连接超时、空闲超时、Ctrl+C 安全停止
- 客户端可经 SOCKS5 代理出口 (支持用户名密码)，配合 Xray / sing-box 走 VLESS+REALITY 等协议
- 实时显示上下行速度、累计流量、运行时间、连接状态、对端 IP；支持静默模式
- 服务端强制密钥认证 (HMAC-SHA256 双向挑战应答)、IP 白名单、暴力破解自动封禁、会话数与资源上限

## 目录结构

```
tinyflow/
├── src/tinyflow.c            全部源代码 (单文件, 约 2100 行)
├── Makefile                  本机编译 / 静态编译 / 单元测试
├── build.sh                  静态交叉编译脚本 (自动下载 musl 工具链)
├── dist/
│   ├── tinyflow-linux-amd64  编译好的可执行文件 (x86_64)
│   ├── tinyflow-linux-arm64  编译好的可执行文件 (aarch64)
│   └── SHA256SUMS
├── tests/
│   ├── unit_test.c           单元测试 (SHA-256/HMAC 标准向量、参数解析、CIDR、令牌桶)
│   └── resource_test.sh      资源占用测试脚本
└── docs/
    ├── RESOURCE_TEST.md      实际资源占用测试结果
    └── resource_raw_amd64.md resource_test.sh 的原始输出
```

## 快速开始

把对应架构的文件复制到两台服务器 (`uname -m` 显示 `x86_64` 用 amd64，`aarch64` 用 arm64)：

```sh
scp dist/tinyflow-linux-amd64 root@服务器:/usr/local/bin/tinyflow
chmod +x /usr/local/bin/tinyflow
```

服务器 A (被测端，监听端口)：

```sh
export TINYFLOW_KEY='换成一个足够长的随机密钥'
tinyflow -s
```

服务器 B (发起端，主动连接)：

```sh
export TINYFLOW_KEY='与服务端相同的密钥'
tinyflow -c 203.0.113.10                      # 默认: 全双工 10 秒
tinyflow -c 203.0.113.10 -m bidir -t 30       # 上传下载同时测 30 秒
tinyflow -c 203.0.113.10 -m up -u 100M        # 只测上传, 限速 100 Mbit/s
tinyflow -c 203.0.113.10 -m down -P 4 -t 1m   # 4 条并发流下载 1 分钟
```

服务端默认监听 TCP 9527 端口 (IPv4 与 IPv6 双栈)，请在防火墙/安全组中放行。

生成随机密钥：`head -c 24 /dev/urandom | base64`

## 测试模式

| 模式 | 参数 | 数据连接 | 说明 |
|---|---|---|---|
| 单向上传 | `-m up` | N 条 | B → A |
| 单向下载 | `-m down` | N 条 | A → B |
| TCP 全双工 | `-m duplex` (默认) | N 条 | 每条 TCP 连接上两个方向同时收发 |
| 双向同时传输 | `-m bidir` | 2N 条 | N 条只上传 + N 条只下载，两个方向互不影响 |

N 由 `-P` 指定 (1–16，默认 1)。"上行"始终指客户端 → 服务端，"下行"指服务端 → 客户端。

`duplex` 测的是单条连接双向复用时的表现 (ACK 与数据共用一条连接)；`bidir` 用独立连接，更接近"上下行带宽各自能跑多少"。

## 命令行参数

### 通用

| 参数 | 说明 |
|---|---|
| `-s, --server` | 服务端模式 |
| `-c, --client HOST` | 客户端模式，连接 HOST (域名、IPv4、IPv6，IPv6 可写成 `[::1]`) |
| `-p, --port N` | 端口，默认 9527 |
| `-k, --key KEY` | 共享密钥 |
| `-K, --key-file FILE` | 从文件第一行读取密钥 |
| 环境变量 `TINYFLOW_KEY` | 同上，三选一，命令行优先 |
| `-4` / `-6` | 只用 IPv4 / 只用 IPv6 |
| `-B, --bind ADDR` | 服务端：监听地址；客户端：本地出口 IP (多 IP 服务器选择源地址) |
| `-I, --interface IFACE` | 绑定网卡 (`SO_BINDTODEVICE`，需要 root 或 `CAP_NET_RAW`) |
| `-i, --interval SEC` | 实时统计刷新间隔，默认 1，最小 0.1，`0` 关闭 |
| `-q, --quiet` | 静默模式。客户端只输出最终结果；服务端不输出每秒统计，只记录会话与安全事件 |
| `-w, --window SIZE` | TCP 收发缓冲区 (`SO_SNDBUF`/`SO_RCVBUF`)，如 `256K`。不设时由内核自动调节 |
| `--idle-timeout SEC` | 运行中超过该时间没有任何数据流动即判定异常并停止，默认 10 |

### 客户端

| 参数 | 说明 |
|---|---|
| `-m, --mode MODE` | `up` / `down` / `duplex` / `bidir`，见上表 |
| `-P, --parallel N` | 每个方向的并发 TCP 流，1–16 |
| `-t, --time T` | 测试时长，默认 10 秒，支持 `30s` `5m` `1h`，`0` 表示不限 (Ctrl+C 结束) |
| `-n, --bytes SIZE` | 最大传输流量 (上行 + 下行合计)，如 `500M` `2G`，达到即停止 |
| `-u, --up-rate RATE` | 上传限速 |
| `-d, --down-rate RATE` | 下载限速 |
| `-r, --rate RATE` | 总带宽限制 (上行 + 下行合计) |
| `--connect-timeout T` | 连接与认证握手超时，默认 5 秒；使用 `--proxy` 时默认 15 秒 |
| `--proxy URL` | 经 SOCKS5 代理连接服务端，见下文"经代理出口测试" |

### 服务端

| 参数 | 说明 |
|---|---|
| `-a, --allow CIDR` | IP 白名单，可重复，最多 32 条。如 `-a 198.51.100.7 -a 10.0.0.0/8 -a 2001:db8::/32` |
| `--max-sessions N` | 最大同时会话数 (1–16)，默认 2 |
| `--max-time T` | 每个会话最长时长，超过由服务端主动结束，默认不限 |
| `--max-rate RATE` | 每个会话总带宽上限 |
| `--max-bytes SIZE` | 每个会话最大流量 |
| `-1, --once` | 完成一次会话后退出 |

### 单位

- 速率 (`-u -d -r --max-rate`)：默认 **bit/s**，1000 进制。`100M` = 100 Mbit/s，`1G` = 1 Gbit/s，`800k` = 800 Kbit/s。以 `B` 结尾表示 **Byte/s**：`10MB` = 10 MByte/s = 80 Mbit/s。也接受 `100Mbps`。
- 流量 (`-n -w --max-bytes`)：1024 进制字节，`K` `M` `G` `T`，可写成 `512M`、`512MB`、`512MiB`。
- 时长：秒，可带 `s` `m` `h`，支持小数如 `1.5`。

## 限速说明

令牌桶的粒度约 10 ms，最大突发量 100 ms。

- **上传限速**在客户端发送时执行。**下载限速**在服务端发送时执行，客户端接收时也执行一次 (多出的数据留在内核缓冲区，通过 TCP 流控反压给对端)。
- **总带宽** (`-r`) 是一个上下行共享的令牌桶，两端同时执行。在 `duplex`/`bidir` 模式下，没有单独限速的方向会先分到额度，避免两个方向抢同一个桶导致分配不均：
  - 只给 `-r 100M`：上下行各 50M
  - `-r 100M -u 30M`：上行 30M，下行 70M
  - `-r 100M -u 80M -d 80M`：两者之和超过总量，按比例缩放为各 50M
- **服务端 `--max-rate`** 按同样的规则拆分，与客户端的设置取较小值。认证成功后服务端会把这个上限告诉客户端，客户端会显示出来。

## 输出说明

客户端实时行 (终端中原地刷新；输出被重定向或终端太窄时改为逐行输出)：

```
[   3.0s] 运行中 203.0.113.10:9527 | 上行 94.12 Mbps 下行 93.80 Mbps | 累计 上 33.52 MB 下 33.40 MB
```

最终结果 (静默模式也会输出)：

```
========== TinyFlow 测试结果 ==========
对端地址   : 203.0.113.10:9527
测试模式   : duplex (TCP 全双工), 并发流 1, 数据连接 1
运行时间   : 10.00 秒
上行       : 本端发送 112.30 MB, 对端接收 112.30 MB, 平均 94.21 Mbps
下行       : 本端接收 111.02 MB, 对端发送 111.02 MB, 平均 93.13 Mbps
合计流量   : 223.32 MB
结束原因   : 达到测试时长
```

"对端接收/对端发送"是测试结束后服务端通过控制连接回传的统计。上行平均速度按对端实际收到的字节计算。

服务端日志：

```
[2025-01-01 12:00:00] TinyFlow 1.0.0 服务端已启动, 监听 [::]:9527, 最大会话 2
[2025-01-01 12:00:05] 新会话 5025492e 来自 198.51.100.7: 模式 bidir(双向同时传输) 数据连接 2 时长 30.0 秒
[会话 5025492e 198.51.100.7]     1.0s 上行 94.34 Mbps 下行 93.12 Mbps | 累计 上 11.25 MB 下 11.10 MB
[2025-01-01 12:00:35] 会话 5025492e 结束 (达到测试时长): 时长 30.00s 上行接收 ...
[2025-01-01 12:01:10] 认证失败: 192.0.2.66
[2025-01-01 12:01:11] 安全: 192.0.2.66 认证失败次数过多, 封禁 600 秒
```

### 退出码

| 退出码 | 含义 |
|---|---|
| 0 | 正常结束 (达到时长/流量、用户 Ctrl+C、服务端限制) |
| 1 | 参数错误 |
| 2 | 网络错误：无法解析、连接失败/超时、连接中断、空闲超时 |
| 3 | 认证失败或被服务端拒绝 (密钥错误、会话已满、参数被拒) |
| 130 | 测试开始前被 Ctrl+C 取消 |

### 停止

- 客户端按 Ctrl+C (或收到 SIGTERM/SIGHUP)：停止发送，等服务端回传统计后输出结果。再按一次立即结束。
- 服务端按 Ctrl+C：通知所有客户端结束，最多等待 3 秒后退出。再按一次立即退出。
- 任意数据连接异常断开、控制连接断开、空闲超时，都会立即停止并输出已有的统计。

## 经代理出口测试 (VLESS+REALITY 等)

TinyFlow 客户端可以通过 SOCKS5 代理连接服务端。控制连接和所有数据连接都经过代理。VLESS、REALITY 等协议由本机的 Xray 或 sing-box 处理，TinyFlow 只需要连它开出的 SOCKS5 端口：

```
服务器 B: tinyflow 客户端 → 127.0.0.1:1080 (B 上的 Xray/sing-box, SOCKS5 入站)
          → VLESS+REALITY 出站 → 代理节点 → 服务器 A (tinyflow 服务端)
```

```sh
tinyflow -c A的IP -k 密钥 --proxy socks5://127.0.0.1:1080 -m bidir -t 30
```

`--proxy` 的写法：

| 写法 | 说明 |
|---|---|
| `socks5://127.0.0.1:1080` | 目标地址在本机解析，代理收到的是 IP |
| `socks5h://127.0.0.1:1080` | 目标域名交给代理 (节点) 解析 |
| `socks5://用户名:密码@127.0.0.1:1080` | 带认证。密码里的 `@` `:` `%` 等写成 `%40` `%3A` `%25` |
| `socks5://[::1]:1080` | 代理是 IPv6 地址时加方括号 |
| 省略端口 | 默认 1080 |

注意：

- 测出来的是"B → 节点 → A"整条链路的速度，还会受到节点带宽和加解密开销的影响。
- A 看到的来源 IP 是**代理节点的出口 IP**。如果 A 开了 `-a` 白名单，要把节点 IP 加进去。
- 服务端 (服务器 A) 也需要升级到 1.1.0 或更高。旧版服务端不认识代理模式下客户端发出的 4 字节前导，会报"协议错误"。直连模式新旧版本可以混用。

### 完整示例：A 指定 IP 和端口，B 经 SOCKS5 测试

假设服务器 A 的公网 IP 是 `203.0.113.10`，监听端口 `9000`；代理节点出口 IP 是 `198.51.100.20`；服务器 B 本机的 Xray / sing-box 在 `127.0.0.1:1080` 开了 SOCKS5。

**1. 两台机器准备同一个密钥**

```sh
head -c 24 /dev/urandom | base64 > /root/tinyflow.key
chmod 600 /root/tinyflow.key
cat /root/tinyflow.key    # 把内容复制到另一台机器的同名文件里
```

**2. 服务器 A：指定 IP 和端口监听**

```sh
tinyflow -s -B 203.0.113.10 -p 9000 -K /root/tinyflow.key

# 推荐: 只允许代理节点连接 (经代理时 A 看到的来源是节点出口 IP)
tinyflow -s -B 203.0.113.10 -p 9000 -K /root/tinyflow.key -a 198.51.100.20
```

不加 `-B` 时监听本机所有 IPv4/IPv6 地址。防火墙/安全组要放行 TCP 9000，例如 `ufw allow 9000/tcp`。

**3. 服务器 B：经 SOCKS5 连接 A**

```sh
# 先确认代理可用, 应返回节点 IP
curl -x socks5h://127.0.0.1:1080 https://ifconfig.me

# 全双工 10 秒 (默认)
tinyflow -c 203.0.113.10 -p 9000 -K /root/tinyflow.key --proxy socks5://127.0.0.1:1080

# 上传、下载同时测 30 秒
tinyflow -c 203.0.113.10 -p 9000 -K /root/tinyflow.key --proxy socks5://127.0.0.1:1080 -m bidir -t 30

# 只测上传, 4 条并发, 1 分钟
tinyflow -c 203.0.113.10 -p 9000 -K /root/tinyflow.key --proxy socks5://127.0.0.1:1080 -m up -P 4 -t 1m

# 只测下载, 限速 200 Mbit/s, 最多 1 GB
tinyflow -c 203.0.113.10 -p 9000 -K /root/tinyflow.key --proxy socks5://127.0.0.1:1080 -m down -d 200M -n 1G -t 0

# 静默模式, 只输出最终结果
tinyflow -c 203.0.113.10 -p 9000 -K /root/tinyflow.key --proxy socks5://127.0.0.1:1080 -m bidir -t 30 -q

# SOCKS5 有用户名密码时 (密码中的 @ : 写成 %40 %3A)
tinyflow -c 203.0.113.10 -p 9000 -K /root/tinyflow.key --proxy 'socks5://用户名:密码@127.0.0.1:1080'
```

**4. 对比：不走代理直连**

```sh
tinyflow -c 203.0.113.10 -p 9000 -K /root/tinyflow.key -m bidir -t 30
```

与经代理的结果对比，就能看出代理链路损失了多少速度。如果 A 开了 `-a 198.51.100.20`，直连会被拒绝，需要再加一个 `-a B的IP`。

| 报错 | 原因 |
|---|---|
| `连接代理 127.0.0.1 失败: Connection refused` | B 上的 Xray / sing-box 没运行，或 SOCKS5 端口写错 |
| `握手失败: 连接被关闭` | 节点连不上 A 的 9000 端口，或 A 的白名单里没有节点 IP |
| `服务端拒绝: 认证失败` | 两边密钥不一致 |
| `握手 ... 超时` | 链路太慢，加 `--connect-timeout 30` |

### 在已有的 Xray 配置里加 SOCKS5 → VLESS 转发

这台机器 (服务器 B) 上的 Xray 无论原来做什么用，都可以再加一个 SOCKS5 入站、一个 VLESS 出站和一条路由规则。尖括号里的值从 `vless://` 分享链接里取 (对应关系见本节最后)。

`inbounds` 里加：

```json
{
  "tag": "tf-socks",
  "listen": "127.0.0.1",
  "port": 1080,
  "protocol": "socks",
  "settings": { "auth": "noauth", "udp": false }
}
```

`outbounds` 里加。**VLESS 出站的格式与 Xray 版本有关**，先用 `xray version` 查看版本：

Xray **v25.9.11 及以后** (含最新的 v26.12) 用扁平写法：

```json
{
  "tag": "tf-vless",
  "protocol": "vless",
  "settings": {
    "address": "<节点地址>",
    "port": <端口>,
    "id": "<UUID>",
    "encryption": "none",
    "flow": "<flow, 链接里没有就删掉这一行>"
  },
  "streamSettings": {
    "network": "tcp",
    "security": "reality",
    "realitySettings": {
      "serverName": "<sni>",
      "fingerprint": "<fp, 一般是 chrome>",
      "publicKey": "<pbk>",
      "shortId": "<sid>",
      "spiderX": "<spx, 没有就留空>"
    }
  }
}
```

Xray **v25.9.11 之前**用 `vnext` 写法 (v25.9.11 – v26.11.9 两种都接受；**v26.12.22 起已删除 `vnext`**，会报 `"settings.vnext" has been removed`)：

```json
"settings": {
  "vnext": [{
    "address": "<节点地址>",
    "port": <端口>,
    "users": [{ "id": "<UUID>", "encryption": "none", "flow": "<flow>" }]
  }]
}
```

`routing.rules` 数组的**最前面**加 (没有 `routing` 就新建 `"routing": {"rules": [...]}`)：

```json
{ "type": "field", "inboundTag": ["tf-socks"], "outboundTag": "tf-vless" }
```

这条规则必须有，否则 SOCKS5 进来的流量会走配置里第一个出站 (通常是直连)，根本不经过节点。`"network": "tcp"` 在新版里也可以写成 `"raw"`，两者等价。

### sing-box

`inbounds` 里加：

```json
{ "type": "socks", "tag": "tf-socks", "listen": "127.0.0.1", "listen_port": 1080 }
```

`outbounds` 里加：

```json
{
  "type": "vless",
  "tag": "tf-vless",
  "server": "<节点地址>",
  "server_port": <端口>,
  "uuid": "<UUID>",
  "flow": "<flow, 没有就删掉>",
  "tls": {
    "enabled": true,
    "server_name": "<sni>",
    "utls": { "enabled": true, "fingerprint": "<fp>" },
    "reality": { "enabled": true, "public_key": "<pbk>", "short_id": "<sid>" }
  }
}
```

`route.rules` 的最前面加：

```json
{ "inbound": ["tf-socks"], "outbound": "tf-vless" }
```

### 分享链接字段对应

```
vless://<UUID>@<节点地址>:<端口>?type=tcp&security=reality&sni=<sni>&fp=<fp>&pbk=<pbk>&sid=<sid>&spx=<spx>&flow=<flow>#备注
```

链接里的值如果有 `%2F` 这类编码 (常见于 `spx`)，填配置时要还原成 `/`。

### 检查与排错

改完重启 Xray / sing-box，先确认代理通了：

```sh
curl -x socks5h://127.0.0.1:1080 https://ifconfig.me    # 应显示代理节点的 IP
```

- **SOCKS5 入站必须监听 `127.0.0.1`**。写成 `0.0.0.0` 又没设密码，任何人都能把这台机器当代理用。
- **"握手失败: 连接被关闭"**：代理连不到 A。常见原因：节点到 A 的端口不通；A 的白名单没有节点 IP；A 是内网地址，而新版 Xray 的直连出站默认拒绝连接内网/回环地址 (节点日志里会出现 `target blocked by a firewall rule`)，需要在节点 freedom 出站的 `firewall` 里放行。
- **节点日志出现 `REALITY: processed invalid connection ... authentication failed`**：客户端与节点的 REALITY 参数不一致，或者 Xray 版本差距太大 (实测 v24.12 及更早的客户端连不上 v26 节点)，升级客户端 Xray 即可。
- **"握手 ... 超时"**：Xray 启动后的第一条连接要花约 5 秒建立，所以 `--proxy` 时连接超时默认是 15 秒；链路特别慢时可用 `--connect-timeout 30` 调大。
- **"SOCKS5 代理要求认证"**：入站设置了 `"auth": "password"`，在 `--proxy` 里写上 `用户名:密码@`。

## 安全

服务端**必须**设置密钥，没有"免认证"模式。

**认证过程**：每条连接 (控制连接和每条数据连接) 建立后，服务端先发 16 字节随机数，客户端回 `HMAC-SHA256(密钥, 请求参数 ‖ 客户端随机数 ‖ 服务端随机数)`，服务端校验通过后再用同一密钥签名应答，客户端也校验服务端。所以：

- 密钥不在网络上传输，截获的报文无法重放
- 客户端可确认对端确实持有密钥，不会把流量打到冒充的服务端
- 数据连接必须携带已认证会话的 ID 并来自同一 IP，否则拒绝

**访问控制与防滥用**：

- `-a` 白名单，不在名单内的 IP 在 accept 后立即关闭，不发送任何数据
- 同一 IP (IPv6 按 /64) 60 秒内认证失败 5 次，封禁 10 分钟，封禁期间的连接直接关闭
- 未完成认证的连接最多 32 个，5 秒内必须完成握手，防止慢速连接占满资源
- `--max-sessions` `--max-time` `--max-rate` `--max-bytes` 限制单个合法用户能消耗的带宽和流量

**密钥保管**：

- 推荐用环境变量 `TINYFLOW_KEY` 或 `-K 文件` (文件权限设为 600)。
- 使用 `-k` 时程序启动后会把命令行中的密钥覆盖为 `xxxx`，`ps` 看不到，但 shell 历史里仍有记录。
- 密钥建议 16 个字符以上；少于 8 个字符会给出警告。

**注意**：认证只保护"谁能用"，测试数据本身是随机字节，**不加密**。

## 低配置 VPS 建议

TinyFlow 自身常驻内存约 0.5 MB，峰值低于 3 MB。实际占内存较多的是**内核的 TCP 缓冲区**：Linux 会按带宽时延积自动调大每条连接的缓冲区，高带宽、高延迟、多并发时可达数 MB 至数十 MB。在 128 MB 内存的机器上：

- 用 `-w 256K` 或 `-w 512K` 限制每条连接的缓冲区，必要时减少 `-P`
- `-w` 太小会限制长距离链路的吞吐：单连接吞吐上限 ≈ 缓冲区 / RTT (如 512 KB / 100 ms ≈ 40 Mbit/s)
- 服务端可用 `--max-sessions 1` 和 `--max-rate` 控制最大负载

程序不写日志文件；需要日志时由 systemd/journald 或重定向收集。

## 作为系统服务运行 (systemd)

```sh
install -m 755 tinyflow-linux-amd64 /usr/local/bin/tinyflow
install -d -m 700 /etc/tinyflow
head -c 24 /dev/urandom | base64 > /etc/tinyflow/key && chmod 600 /etc/tinyflow/key
```

`/etc/systemd/system/tinyflow.service`：

```ini
[Unit]
Description=TinyFlow network test server
After=network-online.target
Wants=network-online.target

[Service]
# 以临时的非特权用户运行; 密钥通过 credentials 传入 (%d = 凭据目录, systemd 248+)
# systemd 低于 248 (如 Ubuntu 20.04): 删除下面两行, 并把 %d/key 改为 /etc/tinyflow/key
DynamicUser=yes
LoadCredential=key:/etc/tinyflow/key
ExecStart=/usr/local/bin/tinyflow -s -q -K %d/key --max-sessions 2 --max-time 10m
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
MemoryMax=32M

[Install]
WantedBy=multi-user.target
```

```sh
systemctl daemon-reload && systemctl enable --now tinyflow
journalctl -u tinyflow -f
```

Alpine (OpenRC) 可用 `nohup tinyflow -s -q -K /etc/tinyflow/key >/var/log/tinyflow.log 2>&1 &`，或写一个 `/etc/init.d` 脚本。

## 编译

### 直接使用预编译文件

`dist/` 下的文件已用 musl 1.2 + GCC 11 静态编译，`dist/SHA256SUMS` 为校验值。

### 交叉编译 (推荐)

```sh
./build.sh            # 编译 amd64 + arm64, 输出到 dist/
./build.sh arm64      # 只编译一个架构
```

脚本优先使用 PATH 中的 `x86_64-linux-musl-gcc` / `aarch64-linux-musl-gcc`；没有则从 <https://musl.cc> 下载交叉工具链 (每个约 100 MB，解压到 `.cache/tc`，只下载一次)。可用 `TC_DIR=` 指定工具链目录，`MUSL_MIRROR=` 指定镜像。需要 `make`、`curl` 或 `wget`、`tar`。

### 在 Alpine 上本机编译

```sh
apk add build-base
make static            # Alpine 的 gcc 默认就是 musl
```

### 其他方式

```sh
make                                     # 系统默认编译器, 动态链接, 用于开发调试
make static CC=musl-gcc                  # Debian/Ubuntu: apt install musl-tools
make test                                # 单元测试
tests/resource_test.sh dist/tinyflow-linux-amd64 10   # 资源占用测试
```

## 协议简述

1 条控制连接 + N 条数据连接，全部是 TCP，同一端口。

1. 每条连接：服务端 → `HELLO` (24 字节，含随机数)；客户端 → `AUTH` (100 字节，类型/模式/流数/会话 ID/时长/流量/三个速率/客户端随机数/HMAC)；服务端 → `REPLY` (56 字节，状态/会话 ID/服务端上限/HMAC)。
2. 所有数据连接认证完成后，服务端在控制连接发 `START`，两端同时开始计时和收发。
3. 停止时客户端对数据连接 `shutdown(SHUT_WR)` 并发 `STOP`；服务端停止发送，读完上行数据后回 `RESULT` (服务端收/发字节数与时长)。服务端因自身限制要结束时先发 `STOP`，客户端再走同样的流程。

数据连接上只传输随机字节，没有分帧，因此不影响吞吐测量。

使用 `--proxy` 时，客户端在 SOCKS5 握手完成后先发 4 字节前导 `TFC1`，再等待 `HELLO`。原因是 VLESS 等代理客户端要等本端先发数据才建立隧道 (实测 Xray 会等约 5 秒)，而 TinyFlow 是服务端先说话，不发前导双方会互相等待。服务端读到前导就丢弃，没有前导也照常处理。

## 已知限制

- 只测试 TCP，不支持 UDP、抖动和丢包率测试。
- 代理只支持 SOCKS5 (TCP CONNECT)，不支持 HTTP 代理；服务端不支持经代理监听。
- `-n` 对下载方向是"收到即停"，网络中已在路上的数据也会被计入，可能略超出设定值。
- 32 位 ARM、MIPS 等其他架构未提供预编译文件，可修改 `build.sh` 中的工具链前缀自行编译。
