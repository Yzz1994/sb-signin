# 烧饼论坛（sb.sb）自动签到助手

Go 实现的常驻签到服务，**支持多账号 + Web 可视化配置 + 浏览器扩展一键获取 Cookie**。

该论坛的签到机制是「登录后进入 `https://sb.sb/checkin/` 页面，点击页面上「立即签到」按钮完成签到」（旧地址 `/signin/` 已 301 跳转）；签到前需先通过页面上的 cap.js 人机验证（工作量证明 + 浏览器环境检测），程序会自动完成该验证，无需人工干预。签到按 UTC 计算、UTC+8 时区每日 08:00 更新。

## 功能

- ✅ 多账号：每个账号独立 Cookie、启用开关、签到统计（连续/本月/累计/最长）
- ✅ Web 管理页面：可视化增删改查账号、手动签到、配置签到时间、查看日志
- ✅ 定时签到：常驻运行，每天到点自动签到所有启用账号
- ✅ 自动人机验证：内置 cap.js 工作量证明（PoW）求解与验证脚本复刻（已适配 2026-12 底新版 instrumentation 协议：布局表 T 随机重排 + 49 项环境探测数组 + state 混叠 + deflate/ChaCha20 加密载荷），全自动通过签到前的人机验证
- ✅ 系统代理感知：自动读取 Windows 系统代理设置（浏览器同款行为）；论坛对部分地区做了访问限制，需代理环境的用户无需额外配置
- ✅ 微信通知：通过 Server酱 推送签到结果到微信（成功/失败/失效均推送）
- ✅ Telegram 通知：通过 Telegram Bot 推送签到结果（与微信独立开关，可同时启用），支持自动获取 Chat ID
- ✅ 安全码：访问 Web 页面、浏览器插件上传 Cookie 均需安全码验证
- ✅ Cookie 辅助获取：
  - 浏览器扩展（推荐）：一键读取 sb.sb 登录 Cookie（含 HttpOnly）并回传本地服务
  - 手动粘贴：支持粘贴整段 `Cookie: name=value; ...` 或 `Copy as cURL` 命令，自动解析

## 安全码

程序**首次运行会自动生成安全码**并打印在控制台，用于登录 Web 页面和浏览器扩展。

```bash
# 查看当前安全码
./sb-signin.exe -show-token

# 重置安全码（随机生成新值）
./sb-signin.exe -reset-token

# 重置为自定义安全码（至少 6 位）
./sb-signin.exe -reset-token 你的自定义值
./sb-signin.exe -reset-token=你的自定义值   # 等号写法

# 查看帮助
./sb-signin.exe -help
```

> 安全码保存在 `data.json` 的 `access_token` 字段。忘记时用 `-show-token` 查看即可。

## 发布与一键部署

### 发布到 GitHub Release（自动化）

已配置好 GitHub Actions（`.github/workflows/release.yml`），推送 tag 即自动打包多平台 Release：

```bash
git tag v1.0.0
git push origin v1.0.0
```

自动构建产物（Windows/Linux/macOS × amd64/arm64 共 6 个）+ 浏览器扩展 `extension.zip`，并生成 Release 说明。

> ⚠️ 发布前请确认：`.gitignore` 已忽略 `data.json`（含 Cookie 和安全码，绝不能提交）。
> 仓库名已配置为 `Yzz1994/sb-signin`，如换了仓库请同步修改 `install.sh` 里的仓库名。

### 一键部署（Linux 系统服务）

```bash
curl -fsSL https://raw.githubusercontent.com/Yzz1994/sb-signin/main/install.sh | sudo sh
```

自定义端口（可选，默认 8080）：
```bash
curl -fsSL https://raw.githubusercontent.com/Yzz1994/sb-signin/main/install.sh | sudo sh -s -- 9000
```

脚本会自动：下载对应架构二进制 → 安装到 `/usr/local/bin` → 创建并启动 `systemd` 服务 → 输出本机 IP 和安全码。

安装完成后：
- 管理页面：`http://<本机IP>:8080`（安全码在安装输出里）
- 查看状态：`systemctl status sb-signin`
- 查看日志：`journalctl -u sb-signin -f`
- 卸载：`systemctl disable --now sb-signin; rm -f /etc/systemd/system/sb-signin.service /usr/local/bin/sb-signin`

## 快速开始

### 1. 启动服务

```bash
cd sb-signin
go build -o sb-signin.exe .   # 或直接运行已编译的 sb-signin.exe
./sb-signin.exe -port 8080
```

参数：
- `-port` Web 端口，默认 `8080`
- `-data` 数据文件，默认 `data.json`

启动后打开浏览器访问 **http://127.0.0.1:8080**

### 开发与自检

```bash
cd sb-signin
go test ./...        # 离线单测：PoW / 验证脚本复刻 / 错误文案提取
```

`testdata/` 下保存了 cap.js 的 challenge 与验证脚本样本（`instr_v3.js` 为 2026-12 起带字段别名与 d 加密的新版），`expected.json` 为 Node.js 按官方算法生成的权威期望值。若论坛升级人机验证导致 `go test` 失败，可重新抓取样本后重新生成期望值：

```bash
# 1. 从签到页 HTML 中找到 data-cap-api-endpoint（形如 https://capjs.net/xxxxxxxxxx/）
# 2. 抓取一份新的 challenge 响应
curl -s -X POST -H "Content-Type: application/json" -H "Origin: https://sb.sb" --data '{}' \
  https://capjs.net/xxxxxxxxxx/challenge -o testdata/challenge.json
# 3. 重新生成 instr.js 与 expected.json
node testdata/gen_expected.js
```

需要联调真实网络时（默认跳过）：

```bash
LIVE_CAP=1    go test -run TestLiveSolveCaptcha -v .   # 校验人机验证可换取 cap-token
LIVE_SIGNIN=1 go test -run TestLiveDoSignin -v .       # 用 data.json 首个账号走完整签到
```

### 人机验证被拒时如何更新指纹载荷

论坛使用 cap.js 人机验证。**2026-12 底**协议已升级为（见 `captcha_v4.go`）：

- 每次 challenge 随机构造一张布局表 `T`（嵌套数组）与哈希种子，把 d 明文各层
  字段/探测项的顺序全部重排（对象字段名以 `fnv(name,seed)>>>16` 匹配）；
- 探测项扩展为 49 个（UA/屏幕/画布/webgl/字体/音频/GPU 等），`sg` 控制信号探测
  为 36 项对象数组（顺序由脚本收集器数组决定）；
- 上报前把 d 明文做 deflate(zlib) 压缩 + ChaCha20 加密（12 字节随机 nonce 前置）
  再 base64（4 常量 + 8 key 字每个 challenge 随机，需从脚本解析）；
- state 仍为原始 4 值与 d 明文的 FNV 混叠结果。

指纹取值来自一份真实 Edge 采样，保存在 `testdata/cap_values_v4.json`（语义名 → 标准值，
字段名与真实浏览器一致，脚本每次只随机布局/下标/常量）。程序按脚本随机布局重建 d 明文并加密。

若以后再次报 `Blocked by instrumentation (failed_challenge / automated_browser_detected)`：

- `failed_challenge`（Wrong browser check answer）：d 的字段/序列化/state 与脚本不一致，
  多半是 cap.js 又改了协议结构，用下面的流程重新采样；
- `automated_browser_detected`：指纹数据本身被识破，需要换一份真实浏览器指纹。

重新采样指纹：

```bash
# 打开签到页/登录页并截图，再按截图里的「点击验证你不是机器人」坐标自动点击
node tools/cap_probe.js
CLICK_XY=669,403 node tools/cap_probe.js
```

工具会在当前目录生成：

- `captured_challenge_<ts>.json`：当次 challenge 响应（含下发脚本）
- `captured_d_<ts>.txt`：redeem 请求体中的 `instr.d`（ChaCha20 密文 base64）
- `captured_redeem_<ts>.json`：完整 redeem 请求体

拿到样本后：

1. 解出脚本（flate）与 d 明文（ChaCha20 + zlib；`captcha_v4.go` 的 `chacha20V4` 可复用），
   把每项探测的语义值整理进 `testdata/cap_values_v4.json`
2. 把 `signin.go` 的 `userAgent` 同步为样本里的 UA（`go test -run TestCapV4TemplateConsistency` 会校验一致性）
3. 把当次下发的脚本保存为 `testdata/instr_v4.js`、密文保存为 `testdata/captured_d_v4_enc.txt`、
   明文保存为 `testdata/captured_d_v4_plain.json`，跑 `go test ./...` 验证重建明文与样本一致
4. 跑 `LIVE_CAP=1 go test -run TestLiveSolveCaptcha -v .` 确认能换取 cap-token

> 采样工具只启用 CDP 的 Network/Page/Input 域，**不能启用 Runtime 域**：验证脚本会用
> `console.debug` + `Error.prepareStackTrace` 陷阱探测调试器，探测到会直接上报，样本即失效。

### 2. 添加账号（二选一）

**方式 A：浏览器扩展（一键，推荐）**

1. 打开 `chrome://extensions`（Edge 为 `edge://extensions`），开启右上角「开发者模式」
2. 点「加载已解压的扩展程序」，选择本项目的 `extension` 目录
3. 浏览器登录 `https://sb.sb/`，点击工具栏上的「烧饼论坛签到 Cookie 助手」图标
4. 确认服务地址为 `http://127.0.0.1:8080`，填上**安全码**，点「获取并发送 Cookie」即可

**方式 B：手动粘贴**

1. 浏览器登录 `sb.sb`，按 `F12` → 应用/Application → Cookies → `sb.sb`
2. 复制 `__Host-bbs_session` 和 `__Host-bbs_csrf` 的值（或整段 Cookie 头）
3. 在 Web 页面点「+ 添加账号」，粘贴到输入框，自动解析后保存

### 3. 配置签到时间

点页面右上角「⚙ 设置」，设置每日签到时间（默认 UTC+8 08:05）。

### 4. 配置微信通知（可选）

1. 打开 `https://sct.ftqq.com/`，用微信扫码登录，关注「Server酱」公众号
2. 在「SendKey」页面复制你的密钥（`SCT` 开头）
3. 在 Web 页面「⚙ 设置」里勾选「启用微信通知」，粘贴 SendKey，保存

配置后，每次签到（定时/手动）完成后都会推送到微信：
- ✅ 成功：列出各账号签到结果和连续天数
- ❌ 失效/失败：立即告警，提醒你更新 Cookie

> 免费版 Server酱 每日有发送条数上限，个人使用足够。

### 5. 配置 Telegram 通知（可选）

1. 在 Telegram 搜索 `@BotFather`，发 `/newbot`，按提示创建一个 Bot，拿到 **Bot Token**（形如 `123456:ABC...`）
2. 在 Telegram 里给你刚创建的 Bot 发任意一条消息
3. 浏览器访问 `https://api.telegram.org/bot<你的Token>/getUpdates`，从返回的 JSON 里找到 `chat.id`（一串数字）
4. 在 Web 页面「⚙ 设置」里勾选「启用 Telegram 通知」，填入 Bot Token 和 Chat ID，保存

微信和 Telegram 两个渠道相互独立，可以只用一个，也可以同时启用。

## 数据存储

所有配置保存在 `data.json`（安全码、账号 Cookie、设置、日志），程序启动时自动创建。文件含登录凭证，**请勿上传到公开仓库**。

## 开机自启

**Windows**：任务计划程序 → 新建任务 → 触发器选「登录时」→ 操作选启动 `sb-signin.exe`（起始目录设为程序所在目录）。

**Linux/macOS（systemd）**：

```ini
[Unit]
Description=sb.sb signin
After=network-online.target

[Service]
WorkingDirectory=/path/to/sb-signin
ExecStart=/path/to/sb-signin/sb-signin
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

## 常见问题

- **登录态失效**：账号显示「失效」，重新用扩展或粘贴方式更新 Cookie。
- **签到失败**：查看日志，多数是网络问题，下一天会自动重试。
- **改了端口扩展连不上**：扩展弹窗里的「服务地址」改成对应端口（扩展的 manifest 已预授权 8080；若改其它端口需同步修改 `extension/manifest.json` 的 `host_permissions` 并重新加载扩展）。
