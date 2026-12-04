# 抖音小游戏「环境检测异常」拦截方案

目标：让 `抖音多开 _41.3.0.ipa`（com.ss.iphone.ugc.Aweme + 一堆注入 dylib）里的
小游戏《守了个桥》不再弹「环境检测异常 / 2027-01-03 09:42 再试」的拦截页。

---

## 0. 先说结论：这条拦截不是小游戏自己的代码

我在这个 IPA 里把中文文案全扫了一遍（UTF-8 + UTF-16LE，1451 个文件、5407 个条目）：

```
Payload/Aweme.app/Aweme                      261072 字节（只是壳，60 个 load command）
load commands #50~#59 全部是 LC_LOAD_WEAK_DYLIB @executable_path/*.dylib：
    libsubstrate / 自动消息_1.0-4 / 自动续火花1.2.3 / SJJAwemeLoginRepair
    / 语音替换AWECommentAudioTweak_1.3 / HideFriends / DYStorage / Yuki
    / 屏蔽抖音检测更新 / DouyinHelper(18MB，主插件)
Payload/Aweme.app/Info.plist                 CFBundleIdentifier = com.ss.iphone.ugc.Aweme（正版 id）
```

结果：**「环境检测异常 / 申诉反馈 / 无法启动小游戏 / 解除风险 / 永久受限」在任何
binary 里都不存在**。也就是说弹窗文案不是本地 App 内置的，来源只有三种：

1. 小游戏包（运行时下载的 JS / Lynx 包，落在沙盒 `Library/Caches/BDPApp/` 之类）；
2. 服务端随响应下发的文案（含 `2027-01-03 09:42` 这个精确到分钟的解封时间）；
3. 抖音小游戏容器（TTApp/BDP）里从服务端拉的配置。

`2027-01-03 09:42` 精确到分钟 + 「持续在风险环境运行可能导致当前账号永久受限」
= 典型的**服务端风控处置**，本地只是把它展示出来。所以：

- 只把弹窗关掉 → 大概率还是进不去（进不去的判定在服务端返回里）；
- 想真进去，得让**这次启动之前的检测结论变成"干净"**，而不是让弹窗消失。

还有一个关键前提要自己先确认（成本 2 分钟，决定后面所有工作值不值得做）：

> 用**正版 App Store 抖音**（同一台手机、同一个账号）进同一个《守了个桥》。
> - 正版能进 → 风控盯的是**你的注入包**（重签名 / dylib / 免广告），本地伪装有效；
> - 正版也拦 → 风控盯的是**账号或设备**，改 IPA 没用，只能换号 / 换设备指纹 / 等解封。

---

## 1. 为什么"以前能用，现在不行"

你这个包里 `AwemeNoAds.dylib`（deb 解出来是 `com.meo.awemenoads`）干的事，从字符串就能看全：

```
BDARewardedVideoAdBaseController   CSJRewardFullScreenBaseVM
AWERewardedVideoManager            sendReward
sendVerifiedRewardWithDuration:type:meta:settingModel:playStartTS:resultBlock:
verifyRewardWithDurationTime:type:success:fail:
disableHostSendReward   rewardSkipDelaySecond   AwemeNoAdsSkipRewardVideoAd
```

它是**伪造"看完激励视频"的校验回调**（`sendVerifiedReward…` / `verifyReward…`）。
广告 SDK 的领奖链路本地能骗过，但**服务端能看到：playStartTS 到领奖的时间差 ≈ 0、
激励视频曝光/完播事件缺失**。这种数据模式是风控模型里最容易被抓的一类。
所以时间线通常是：先灰度（能用）→ 模型收敛（开始拦）→ 处置落地（弹你截图这个页）。

顺带一个可调的点：把 `rewardSkipDelaySecond` 设成 15~30，让领奖时间差落在正常区间，
比 0 秒领奖的痕迹小得多——但这只能降低再次被判的概率，不解决已经下发的处置。

---

## 2. 目录

```
aweme_risk_bypass/
├─ tweak/                     Theos 工程（编译出 AwemeRiskBypass.dylib）
│   ├─ Tweak.x                三层实现：UI 拦截 / 环境伪装 / 判定中和
│   ├─ Makefile
│   ├─ control
│   └─ AwemeRiskBypass.plist  注入 Filter（bundle id）
├─ frida/
│   ├─ probe_alert.js         先定位：谁画了这个弹窗（带调用栈）
│   └─ bypass_env.js          不编译也能先验证：拦截 + 伪装
├─ tools/inject_lc.ps1        Windows 一键：加 LC_LOAD_WEAK_DYLIB + 塞 dylib + 重打包
├─ .github/workflows/build.yml  没有 Mac 就云端编 dylib
└─ out/                       注入后的 IPA 输出目录
```

`tools/inject_lc.ps1` 我在这台机器上**已经跑通验证过**：

```
ncmds=60 sizeofcmds=6712 lcEnd=6744
FREE PAD: 9640 bytes
WROTE LC_LOAD_WEAK_DYLIB cmdsize=64 name=@executable_path/AwemeRiskBypass.dylib
VERIFY OK #60 @executable_path/AwemeRiskBypass.dylib
ncmds 60 -> 61 ; sizeofcmds 6712 -> 6776 ; filesize 261072
```

（`Aweme` 壳的 load command 区后面有 9640 字节 0 填充，正好够塞新指令，不用挪段。）

---

## 3. 执行顺序

### 第 1 步 · 定位（5 分钟，越狱设备或 frida 注入都行）

```bash
frida -U -f com.ss.iphone.ugc.Aweme -l frida/probe_alert.js
# 进小游戏 → 等弹窗
```

看 `[HIT ...]` 那几行：

- 有 `[HIT alert]` / `[HIT present]` → **原生弹窗**，走第 2 步的 UI 拦截就能去掉；
- 只有 `[HIT label]` → **自绘弹窗**，Tweak.x 里的 label 摘除逻辑管用；
- 什么都没有 → 是 **H5/Lynx 里弹的**（服务端下发）。那就只能从判定层下手：
  看 `class ...` 那批候选类，找 `xxxRiskControl` / `xxxEnvCheck` 这类名字，
  再 `frida-trace -U -m "-[那个类 *]"` 抓一次启动。

同时 `probe` 会打印本次加载的注入模块名，确认 dylib 都被认识到了。

### 第 2 步 · 先验证有没有用（别急着编译）

```bash
frida -U -f com.ss.iphone.ugc.Aweme -l frida/bypass_env.js
```

它做四件事：拦截带关键词的弹窗、摘掉自绘弹窗宿主视图、
伪装 dyld 镜像 / 文件存在性 / `P_TRACED` / `DYLD_INSERT_LIBRARIES` / `dlopen` / `dlsym`、
对 `BDPRiskControlManager` 之类候选类做返回值中和。

如果这一步就能进游戏 → 说明是**本地判定**，接着做第 3 步固化成 dylib。
如果弹窗没了但还是卡在加载 → 服务端拦的，跳到第 5 步。

### 第 3 步 · 编译并注入

编译（三选一）：

```bash
# A. 有 Mac / WSL+theos
cd tweak && make FINALPACKAGE=1
# 产物：tweak/.theos/obj/AwemeRiskBypass.dylib（arm64 / arm64e）

# B. 没有工具链：把仓库推到 GitHub，跑 .github/workflows/build.yml，
#    从 Artifacts 下载 AwemeRiskBypass-dylib

# C. 手机端 theos（NewTerm）
```

注入 + 重打包（Windows 直接跑）：

```powershell
cd aweme_risk_bypass\tools
.\inject_lc.ps1 -Dylib ..\..\AwemeRiskBypass.dylib -Name AwemeRiskBypass.dylib
# 默认取 抖音多开 _41.3.0.ipa，输出 out\抖音多开 _41.3.0__injected.ipa
# 会自动删掉旧的 _CodeSignature 条目，等重签工具重建
```

参数：`-Ipa` 指定别的包、`-Name` 换文件名、`-KeepSignature` 保留签名目录。

重签 + 安装：Sideloadly（勾 `Inject dylib` 也能代替上面的脚本）/ Esign / 爱思助手，
用你自己的证书签名后装。

> 注意：多开版如果改过 bundle id，把 `tweak/AwemeRiskBypass.plist` 和
> `Tweak.x` 里不需要改，但重签时必须保证 Info.plist 的 CFBundleIdentifier
> 还是 `com.ss.iphone.ugc.Aweme`——小游戏平台对 bundle id 有白名单校验，
> 改过的 id 本身就是风险特征。

### 第 4 步 · 清掉本地那份"处置缓存"

服务端下发的处置，客户端一般会缓存，清掉能让 App 重新问一次服务端：

```
Library/Preferences/com.ss.iphone.ugc.Aweme.plist
Library/Caches/BDPApp/            Library/Caches/TTApp/
Library/Caches/com.bytedance.minigame/
Library/Application Support/      里面 BDP / MiniGame 相关目录
Documents/ 下的 bdp / minigame 目录
```

做法：设置里卸载重装（最干净）→ 或用爱思「应用沙盒」进目录删上面这些 →
Keychain 里的 `com.ss.iphone.ugc.Aweme` 记录需要越狱设备才能清
（`keychain_dumper` / `SSH + sqlite3 keychain-2.db`）。

### 第 5 步 · 如果确认是服务端处置

本地改不动，只有三条路：

1. **换设备指纹**：删掉 App 全部数据 + 改 keychain + 重装 → `device_id` / `iid` 重算；
   同一台机器上换 Apple ID 重下正版也是这个效果；
2. **换号**：处置挂在账号上的话，换号最直接；
3. **等**：`2027-01-03 09:42` 就是解封时间点。

---

## 4. Tweak.x 里可以调的地方

| 位置 | 作用 |
| --- | --- |
| `ARBKeywords()` | 弹窗关键词，遇到新文案往里加 |
| `ARBBadPaths()` | 越狱/注入路径黑名单，`fileExists/stat/access/fopen/opendir` 全部返回不存在 |
| `ARBHiddenModules()` | 从 `_dyld_image_count/name` 里隐掉的模块名，必须包含你注入的每个 dylib |
| `kRules[]` | 判定层中和表，探测出真实类名/方法名后往里加一行 `{类, 方法, ARBRetNO}` |
| `ARBDumpClasses()` | 启动 3 秒后把 Risk/Detect/BDP/TTApp 相关类的全部方法写到 `Documents/ARB_dump.txt` |

`ARB_dump.txt` 和 `ARB_log.txt` 都在 App 沙盒 `Documents/` 里，爱思「应用沙盒」
直接能拉出来看——这是没有 frida 时定位判定点的最省事办法。

---

## 5. 一个必须知道的事实

拦掉这个弹窗 ≠ 账号安全。截图里那句「持续在风险环境运行可能导致当前账号永久受限」
是服务端写的，处置权在服务端：本地伪装能让你**这一次**进得去，
但只要免广告还在伪造 `sendVerifiedReward`，服务端的样本会一直累积。
真想长期不炸：注入面越小越好（只留 `AwemeNoAds`，去掉 8 个业务 dylib），
`rewardSkipDelaySecond` 拉到 20s 左右，别用改过 bundle id 的多开端跑小游戏。

---

## 6. 正版也被拦（服务端已记账）之后怎么办

前提确认：正版 App Store 抖音、同机同号，同样进不去 → 处置挂在**账号或设备**维度，
本地那套「环境伪装」全部无效，因为服务端根本没在问你环境。

### 6.1 先分清是账号维度还是设备维度（3 分钟）

拿一个**从没在这台机器上玩过小游戏**的账号，正版抖音再试一次：

| 结果 | 结论 | 有效路径 |
| --- | --- | --- |
| 新号能进 | **账号维度** | 换号，或走 6.3 的响应改写把 start 接口的拒绝抹平 |
| 新号也进不去 | **设备维度** | device_id/keychain 被记账，见 6.2 |

### 6.2 设备维度：重置指纹

服务端的 device 键值来自 `device_id`（落 keychain，卸载不消失）+ `idfv` + `iid`：

- 非越狱设备：卸载 App 不清 keychain，`device_id` 会复活 → 换 Apple ID 重下 + 抹机（最有效）；
- 越狱设备：清 keychain 里 `com.ss.iphone.ugc.Aweme` 相关记录后重装，
  `idfv` 随「删除全部同厂商 App」而重新生成。

代价是登录态、关注的号全部重来，等于换了个人在用。

### 6.3 「跳过上报」到底能不能进游戏

能拦，但要认清三件事：

1. **不上报 ≠ 服务端不知道你是谁**。`device_id` / `iid` 每个请求都带着，
   你把自己的环境报告掏空，服务端依然认得这个设备，照样返回拒绝；
2. **正确的做法不是"不报"，而是"报一个干净的身份"**：把上报体里的
   `is_root` / `is_jailbreak` / `hook` / `inject` 之类字段清 0，而不是不发；
3. **唯一有机会真进去的本地动作是改写 start 接口的响应**：小游戏的代码包通常从
   CDN 直取（带签名 URL），服务端只在 start 接口做鉴权。如果拒绝只体现在那个
   JSON 里，把它抹平后 CDN 拉包不受影响，游戏就起来了。

对应脚本：

```bash
# 1) 抓请求/响应，定位是哪个接口在拒
frida -U -f com.ss.iphone.ugc.Aweme -l frida/unpin.js      # 先过证书校验
frida -U -f com.ss.iphone.ugc.Aweme -l frida/trace_net.js  # 看 [REQ]/[JSON]

# 2) 上报抑制 + 响应改写
frida -U -f com.ss.iphone.ugc.Aweme -l frida/rewrite_guard.js
```

`rewrite_guard.js` 干两件事：

- **A 上报抑制**：URL 命中 `risk|report|settings|env|security` 的请求，`HTTPBody` 直接返回 nil；
  `x-tt-*` 风险头清空；
- **B 响应改写**：`+[NSJSONSerialization JSONObjectWithData:options:error:]` 出来后递归走
  dict，键名命中 `ban|forbid|deny|risk|block|limit|expire|can_start|allow` 的，
  数字清 0、字符串清空；命中会打 `[PATCH] $.xxx` 日志。

跑完后按日志把真实键名硬编码进 `RISK_KEYS` 附近的白名单，比正则扫全表安全
（避免把正常业务字段一起抹掉，比如 `limit` 可能真是列表分页）。

如果 `[JSON]` 里根本看不到拒绝字段、或者改完 CDN 也 403 → 鉴权链路比这深，
本地这条路到此为止，回到 6.2 换身份，或者等 `2027-01-03 09:42`。

### 6.4 最省事的一条路：绕开宿主

《守了个桥》这类字节小游戏，很多在微信小游戏 / TapTap / Steam 有同名或换皮版本。
检索式：`守了个桥 小游戏`、`收了个桥 同款`、`抖音小游戏 移植 微信`，
在微信小游戏里搜同款名 —— 换宿主等于换了一整套风控，账号封禁也不通用。

---

## 7. 离线挖掘与目标修正（2026-12-04 续作）

原先 `bypass_env.js` / `Tweak.x` 里中和的 `BDPRiskControlManager`、`BDPEnvironmentDetector`、
`TTAppRiskManager` 是**猜的**，包内无对应符号。用 `tools/analyze_ipa.py`（纯 `zipfile`，
不需要 7z/otool）重扫 2132 个代码类文件 / 1131.5 MB，拿到真实判定链：

```
MiniAppLaunchInterceptorService.$shouldInterceptCOROUTINE$0   KMP suspend 判定
IMiniAppLaunchInterceptService.InterceptResult / .InterceptResultData
AWEKMPIMiniAppLaunchInterceptService / AWEKMPIMiniAppLaunchInterceptor
BDPBlockEnterService / BDPBlockEnterModel / BDPBlockEnterIssueItemModel
BDPNativeGameLaunchChecker / BDPNativeGameLaunchObject
AppLaunchScheduler$requestMiniAppMetaPkg$1..$6
```

可直接 hook 的 ObjC 方法：

```
-[BDPBlockEnterService checkIfNeedBlockEnterWithUniqueID:pagePath:launchFrom:entranceForm:]
-[... initWithShouldIntercept:reason:]
-[... initWithShouldIntercept:reason:shouldReport:]
-[... isShouldIntercept] / -[... shouldIntercept] / -[... shouldInterceptForPlay:]
-[BDPNetworkMonitor logResponse:]
-bdx_sccShouldInterceptWithRiskInfo:withWebView:forURL:
```

实测接口路径：`/mgplatform/api/apps/live/game/start`、`/gameplay/%@/get_launch_info/`、
`/aweme/v3/user/punish/count`、`/aweme/v1/im/punish/ban_info/`、
`/aweme/v2/microapp/client/event/report`、`/bdp/remote/response`、
`bytedance://bdp/launchApp?app-parameter-base64=`。

### 工具用法

```bash
# 离线重扫（换 IPA 时改 -i）
python tools/analyze_ipa.py -i "path/to.ipa" -o out/analysis
# 产物：targets.json / endpoints.txt / classes.txt / selectors.txt /
#       keys.txt / focus.txt / strings.txt，详见 out/analysis/REPORT.md
```

Windows 真机侧（需越狱机 + frida-server + `pip install frida-tools`）：

```bat
tools\run_frida.bat 1    rem trace：真实拦截类命中 + 请求/响应，日志 out\hunt_trace.log
tools\run_frida.bat 2    rem patch：HUNT_PATCH=1，强制 shouldIntercept = NO
tools\run_frida.bat 3    rem rewrite_guard：上报抑制 + 响应字段白名单改写
tools\run_frida.bat 4    rem trace_net
tools\run_frida.bat 5    rem probe_alert
```

`hunt_intercept.js` 的环境变量：`HUNT_PATCH=1` 开启强制放行；`HUNT_DUMP_ALL=1` 打印所有请求。
KMP 的 `shouldIntercept` 返回 `InterceptResult` 对象，先 trace 结构再决定是否 patch，
不要直接 `retval.replace(0)`。

`rewrite_guard.js` 已修两个运行期问题：不可变 `__NSDictionaryI` 不能直接 `setObject:forKey:`
（改为递归构造可变副本）；字段名改为精确白名单（`is_punish` / `punish_icon` / `punish_icon_dark`
/ `status_code` / `error_code` / `can_start` / `block_until` / `ban_until` / `risk_level` 等），
避免把分页 `limit` 一起抹掉。

