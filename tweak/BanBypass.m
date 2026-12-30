// BanBypass.m v31 — iOS 汽水音乐《守了个桥》(appid tt818df7301e82d58b02)
//   封禁弹窗屏蔽（v27 等长原地补丁）+ 变速悬浮窗（v30 改由 JavaScriptCore 注入，不改 game.js 长度）
//
// v28/v29 卡在“正在加载 100%”的根因：宿主/ODRX 加载器按原长度（8,943,568）或原对象校验 game.js，
//   我们在 NSData 上 append bootstrap 变成 8,950,969 字节 / 换了新 NSMutableData 对象 → 游戏脚本没被执行。
// v30 方案：
//   1) 恢复 v27 的“原地等长”改写（NSMutableData 直接改字节，不换对象、不变长度），封禁补丁照常生效；
//   2) 变速脚本不再塞进 game.js 文件数据，而是 interpose JavaScriptCore C 接口
//        JSStringCreateWithUTF8CString / JSStringCreateWithCharacters：
//      当 JS 引擎把 8.9MB 的 game.js 源码转成 JSString 时，顺手打 P1/P2 并在末尾追加 bootstrap，
//      既绕过文件长度/对象校验，又能进同一个 JS 全局上下文（和 v27 同样的补丁效果）。
//
// v28 新增：在 v27 已验证的完整明文返回点上，对 game.js 末尾追加约 6.6KB 自包含 JS：
//   1) 平滑虚拟时钟：包装 Date.now / performance.now / requestAnimationFrame，
//      按真实增量 × 倍率推进累计时间，不做时间跳变；不碰 new Date()/存档/网络/服务端时间；
//   2) Cocos 2.x 悬浮窗：右上角可拖动面板（SPD -/+ 0.25 步进、长按连调、折叠），
//      倍率持久化到 localStorage("bb_speed")，下次进游戏自动恢复；
//   3) 幂等检查 __bbSpeedBoot 标记，重复读取不重复追加；不改变 v27 的 P1/P2 偏移与语义。
//
// v26 真机日志结论（2026-12-29，Documents/banbypass.log + bb_captured_game_1/2.js）：
//   1) iOS 真实 game.js 完整解密后与安卓 1.17.26 版逐字节一致（共 8,943,568 字节）：
//        P1  i.gmssbo6q=function(e){r.showUI({type:e})}    偏移 2211819，全文件仅 1 处
//        P2  !e||"openid_ban"!=e.errmsg                    偏移 2315428，全文件仅 1 处
//      与安卓补丁 patch-pkg-ban-1229.mjs 的两个等长替换完全对得上。
//   2) iOS 读取链路：解码器 BDPPkgFileDecrypter 的 decryptedMutableData:inRange: 被按 4KB 分块调用
//      ~1094 次（同一块 8.9MB 缓冲，截图时前 87.6% 已明文、1024B/8192B 的加密块还没解完），
//      随后 -decryptFileWithName:data: 返回【完整明文】8.9MB NSData，
//      再经 BDPODRXLoader -getDataWithFilePath:offset:size:error: 返回给 JS 运行时。
//   3) v26（零修改）仍闪退的根因：在 decM 里对 8.9MB 全文做两次 memmem 扫描、且每次命中还写一行日志
//      （每次打开游戏约 1100 次调用 × 2 次扫描 × 8.9MB），再把 9MB 同步落盘 2 次，主线程被拖死
//      → 看门狗 SIGKILL（所以 banbypass_crash.log 里没有任何记录）。与“改 JS”无关。
//
// v27 做法（极轻量，只改最终明文，不碰热路径）：
//   1) 删除 decM hook、删除所有 reader 日志、删除 JS 落盘、删除逐次扫描；
//   2) 只在两个「完整明文返回点」打补丁（O(1) 长度门限，仅 4MB~20MB 的返回对象才会进入）：
//        BDPPkgFileDecrypter -decryptFileWithName:data:
//        BDPODRXLoader       -getDataWithFilePath:offset:size:error:
//      可变 NSData（NSConcreteMutableData）→ 原地改；不可变 → mutableCopy 改完返回新对象；
//      先按已知偏移快速比对，否则 memmem 扫描；P1 / P2 各自幂等，已打过不重复改；
//   3) 兜底：若 JS 运行时拿到的是 8.9MB 的 NSString 而不是 NSData，则在脚本执行入口
//        BDPRuntime / BDPJCContext / BDPQJContext / BDPWKGamePage / BDPWebViewPage /
//        BDPAnnieViewPage / 5 个 BusinessEngine 的 evaluateScript 上做「长度 ≥ 5M 字符才检查」，
//      命中则换成打好补丁的新 NSString 再交给原方法；
//   4) 日志只保留：启动 1 行、hook 数 1 行、每次打补丁 1 行、每 10 秒 1 行 [stat]；
//   5) 保留崩溃信号捕获 → Documents/banbypass_crash.log。
// 只屏蔽本地弹窗，不联网、不动服务器、不改存档；服务端封禁状态本身不变。

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <dispatch/dispatch.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <unistd.h>
#import <time.h>
#import <string.h>
#import <stdlib.h>
#import <signal.h>
#import <fcntl.h>
#import <execinfo.h>
#import <dlfcn.h>

static NSRecursiveLock *gBBLock = nil;
static NSString *gBBLogPath = nil;
static int gBBHookOK = 0;
static int gBBPatchCnt = 0;
static int gBBBigReads = 0;
static int gBBJscHits = 0;
static time_t gBBCtorTime = 0;
static char gBBCrashPath[600];

// 补丁模式串（长度必须与原串严格相等，替换后 JS 语法保持合法）
static const char kP1[]  = "i.gmssbo6q=function(e){r.showUI({type:e})}";   // 42 字节
static const char kP2[]  = "!e||\"openid_ban\"!=e.errmsg";                 // 26 字节
static char gP1N[64];
static char gP2N[64];
static const size_t kP1Len = 42;
static const size_t kP2Len = 26;
static const size_t kP1Off = 2211819;   // iOS 1.17.26 明文偏移（快速路径）
static const size_t kP2Off = 2315428;

// v29: 追加到 game.js 末尾的变速 + 悬浮窗 JS（由 E:/shouqiao/tmp/emul/bb_speed_panel.js 生成）
static const char kBBBootstrap[] =
    ";(function(){\n"
    "  var G = (typeof globalThis !== 'undefined') ? globalThis : (typeof window !== 'undefined' ? window : this);\n"
    "  if (G.__bbSpeedBoot) return;\n"
    "  G.__bbSpeedBoot = 1;\n"
    "\n"
    "  // ---------- 平滑虚拟时钟：只加速 JS 时间流，不做时间跳变 ----------\n"
    "  // performance.now 必须与原生值连续（Cocos 引擎在 game.js 之前已取过原生时钟），\n"
    "  // 否则首帧 dt 会变成大负数导致卡死在加载 100%。\n"
    "  var SP = 1;\n"
    "  try {\n"
    "    var sv = parseFloat(G.localStorage && G.localStorage.getItem('bb_speed'));\n"
    "    if (sv >= 0.25 && sv <= 8) SP = sv;\n"
    "  } catch (e) {}\n"
    "  var realDate = Date.now.bind(Date);\n"
    "  var perfObj = (typeof performance !== 'undefined') ? performance : (G.performance || null);\n"
    "  var realPerf = (perfObj && perfObj.now) ? perfObj.now.bind(perfObj) : null;\n"
    "\n"
    "  var rDateLast = realDate(), vDate = rDateLast;\n"
    "  var rPerf0 = realPerf ? realPerf() : 0;\n"
    "  var rPerfLast = rPerf0, vPerf = rPerf0;\n"
    "  function tick() {\n"
    "    var r = realDate(), dt = r - rDateLast;\n"
    "    if (dt < 0) dt = 0;\n"
    "    if (dt > 500) dt = 500;   // 后台唤醒/卡顿时不产生时间跳变\n"
    "    rDateLast = r;\n"
    "    vDate += dt * SP;\n"
    "    if (realPerf) {\n"
    "      var p = realPerf(), dp = p - rPerfLast;\n"
    "      if (dp < 0) dp = 0;\n"
    "      if (dp > 500) dp = 500;\n"
    "      rPerfLast = p;\n"
    "      vPerf += dp * SP;\n"
    "    }\n"
    "  }\n"
    "  function defProp(obj, key, fn) {\n"
    "    if (!obj) return;\n"
    "    try { obj[key] = fn; } catch (e) {}\n"
    "    try {\n"
    "      if (obj[key] !== fn) Object.defineProperty(obj, key, { configurable: true, writable: true, enumerable: false, value: fn });\n"
    "    } catch (e) {}\n"
    "  }\n"
    "  defProp(Date, 'now', function(){ tick(); return Math.floor(vDate); });\n"
    "  if (perfObj) defProp(perfObj, 'now', function(){ tick(); return vPerf; });\n"
    "  var raf = G.requestAnimationFrame ? G.requestAnimationFrame.bind(G) : null;\n"
    "  if (raf) {\n"
    "    defProp(G, 'requestAnimationFrame', function(cb) {\n"
    "      return raf(function() { tick(); return cb(vPerf); });\n"
    "    });\n"
    "  }\n"
    "\n"
    "  function clampSpeed(s) {\n"
    "    s = Number(s);\n"
    "    if (!isFinite(s)) s = 1;\n"
    "    return Math.round(Math.max(0.25, Math.min(8, s)) * 4) / 4;\n"
    "  }\n"
    "  function fmtSpeed(s) {\n"
    "    return 'SPD ' + (s === Math.floor(s) ? s.toFixed(0) : s.toFixed(2).replace(/0$/, '')) + 'x';\n"
    "  }\n"
    "  var lblComp = null;\n"
    "  function setSpeed(s) {\n"
    "    SP = clampSpeed(s);\n"
    "    G.__bbSpeed = SP;\n"
    "    try { G.localStorage && G.localStorage.setItem('bb_speed', String(SP)); } catch (e) {}\n"
    "    try { if (lblComp) lblComp.string = fmtSpeed(SP); } catch (e) {}\n"
    "    return SP;\n"
    "  }\n"
    "  G.__bbSetSpeed = setSpeed;\n"
    "  G.__bbGetSpeed = function(){ return SP; };\n"
    "  setSpeed(SP);\n"
    "\n"
    "  // ---------- 悬浮窗（Cocos Creator 3.x 为主，兼容 2.x） ----------\n"
    "  var CC = null, panel = null, panelScene = null, collapsed = false, holdTimer = null, initTimer = null;\n"
    "  var dbg = { boot: 1, cc: 0, panel: 0, v3: 0, err: '' };\n"
    "  G.__bbDbg = dbg;\n"
    "\n"
    "  function getCC() {\n"
    "    try {\n"
    "      if (G.cc && (G.cc.director || G.cc.view)) return G.cc;\n"
    "      if (G.cclegacy && (G.cclegacy.director || G.cclegacy.view)) return G.cclegacy;\n"
    "      if (G.System && G.System.get) {\n"
    "        var m = G.System.get('cc');\n"
    "        if (m && (m.director || m.view)) return m;\n"
    "      }\n"
    "    } catch (e) {}\n"
    "    return null;\n"
    "  }\n"
    "  function isV3(cc) {\n"
    "    try { return !!(cc.UITransform || (cc.Layers && cc.Layers.Enum)); } catch (e) { return false; }\n"
    "  }\n"
    "  function uiLayerOf(cc) {\n"
    "    try {\n"
    "      if (cc.Layers && cc.Layers.Enum) {\n"
    "        var v = cc.Layers.Enum.UI_2D;\n"
    "        if (typeof v === 'number') return v;\n"
    "      }\n"
    "    } catch (e) {}\n"
    "    return 1 << 25;\n"
    "  }\n"
    "  function ensureUT(cc, n) {\n"
    "    if (!isV3(cc)) return null;\n"
    "    try {\n"
    "      var UT = cc.UITransform;\n"
    "      if (!UT || !n) return null;\n"
    "      var ut = n.getComponent ? n.getComponent(UT) : null;\n"
    "      if (!ut && n.addComponent) ut = n.addComponent(UT);\n"
    "      return ut;\n"
    "    } catch (e) { return null; }\n"
    "  }\n"
    "  function mkNode(cc, name) {\n"
    "    var n = new cc.Node(name || '');\n"
    "    ensureUT(cc, n);\n"
    "    return n;\n"
    "  }\n"
    "  function setAnchor(cc, n, x, y) {\n"
    "    var ut = ensureUT(cc, n);\n"
    "    if (ut && ut.setAnchorPoint) { try { ut.setAnchorPoint(x, y); return; } catch (e) {} }\n"
    "    try { if (n.setAnchorPoint) n.setAnchorPoint(x, y); } catch (e) {}\n"
    "  }\n"
    "  function setSize(cc, n, w, h) {\n"
    "    var ut = ensureUT(cc, n);\n"
    "    if (ut && ut.setContentSize) { try { ut.setContentSize(w, h); return; } catch (e) {} }\n"
    "    try { if (n.setContentSize) n.setContentSize(w, h); } catch (e) {}\n"
    "  }\n"
    "  function setLayer(cc, n) {\n"
    "    if (!isV3(cc)) return;\n"
    "    try { n.layer = uiLayerOf(cc); } catch (e) {}\n"
    "  }\n"
    "  function setLayerTree(cc, n) {\n"
    "    setLayer(cc, n);\n"
    "    var ch = (n && n.children) || [];\n"
    "    for (var i = 0; i < ch.length; i++) setLayerTree(cc, ch[i]);\n"
    "  }\n"
    "  function getXY(cc, n) {\n"
    "    try {\n"
    "      if (n && n.getPosition) { var p = n.getPosition(); return { x: p.x, y: p.y }; }\n"
    "    } catch (e) {}\n"
    "    try { return { x: n.x || 0, y: n.y || 0 }; } catch (e2) { return { x: 0, y: 0 }; }\n"
    "  }\n"
    "  function setXY(cc, n, x, y) {\n"
    "    try { n.setPosition(x, y, 0); return; } catch (e) {}\n"
    "    try { n.setPosition(x, y); return; } catch (e2) {}\n"
    "    try { n.x = x; n.y = y; } catch (e3) {}\n"
    "  }\n"
    "  function curScene(cc) {\n"
    "    try {\n"
    "      if (cc.director) {\n"
    "        if (cc.director.getRunningScene) { var s = cc.director.getRunningScene(); if (s) return s; }\n"
    "        if (cc.director.getScene) { var s2 = cc.director.getScene(); if (s2) return s2; }\n"
    "      }\n"
    "    } catch (e) {}\n"
    "    return null;\n"
    "  }\n"
    "  function findCanvas(cc, scene) {\n"
    "    if (!scene) return null;\n"
    "    try {\n"
    "      var stack = [scene], guard = 0;\n"
    "      while (stack.length && guard++ < 4000) {\n"
    "        var n = stack.pop();\n"
    "        if (!n) continue;\n"
    "        try {\n"
    "          if (cc.Canvas && n.getComponent && n.getComponent(cc.Canvas)) return n;\n"
    "        } catch (e) {}\n"
    "        var ch = n.children || [];\n"
    "        for (var i = 0; i < ch.length; i++) stack.push(ch[i]);\n"
    "      }\n"
    "    } catch (e) {}\n"
    "    return null;\n"
    "  }\n"
    "  function visSize(cc) {\n"
    "    var v = null;\n"
    "    try { if (cc.view && cc.view.getVisibleSize) v = cc.view.getVisibleSize(); } catch (e) {}\n"
    "    if (!v || !v.width || !v.height) { try { if (cc.director && cc.director.getVisibleSize) v = cc.director.getVisibleSize(); } catch (e) {} }\n"
    "    if (!v || !v.width || !v.height) { try { if (cc.winSize && cc.winSize.width) v = cc.winSize; } catch (e) {} }\n"
    "    if (!v || !v.width || !v.height) { try { if (cc.screen && cc.screen.windowSize && cc.screen.windowSize.width) v = cc.screen.windowSize; } catch (e) {} }\n"
    "    if (!v || !v.width || !v.height) v = { width: 960, height: 640 };\n"
    "    return { width: v.width, height: v.height };\n"
    "  }\n"
    "  function stopEv(e) { try { e.stopPropagation(); } catch (err) {} }\n"
    "  function evLoc(e) {\n"
    "    try { if (e && e.getUILocation) return e.getUILocation(); } catch (err) {}\n"
    "    try { if (e && e.getLocation) return e.getLocation(); } catch (err) {}\n"
    "    return { x: 0, y: 0 };\n"
    "  }\n"
    "  function bindBtn(cc, node, onTap, onHold) {\n"
    "    try {\n"
    "      var ET = cc.Node.EventType;\n"
    "      node.on(ET.TOUCH_START, function(e) {\n"
    "        stopEv(e);\n"
    "        onTap();\n"
    "        if (onHold) {\n"
    "          if (holdTimer) clearInterval(holdTimer);\n"
    "          holdTimer = setInterval(onHold, 130);\n"
    "        }\n"
    "      }, node);\n"
    "      var end = function(e) {\n"
    "        stopEv(e);\n"
    "        if (holdTimer) { clearInterval(holdTimer); holdTimer = null; }\n"
    "      };\n"
    "      node.on(ET.TOUCH_END, end, node);\n"
    "      node.on(ET.TOUCH_CANCEL, end, node);\n"
    "    } catch (err) {}\n"
    "  }\n"
    "  function makeBox(cc, parent, w, h, x, y, r, g, b, a) {\n"
    "    var n = mkNode(cc, 'bb_box');\n"
    "    setAnchor(cc, n, 0.5, 0.5);\n"
    "    setSize(cc, n, w, h);\n"
    "    setXY(cc, n, x, y);\n"
    "    setLayer(cc, n);\n"
    "    var gr = null;\n"
    "    try { if (cc.Graphics) gr = n.addComponent(cc.Graphics); } catch (e) {}\n"
    "    if (gr) {\n"
    "      try {\n"
    "        gr.rect(-w / 2, -h / 2, w, h);\n"
    "        gr.fillColor = new cc.Color(r, g, b, a == null ? 255 : a);\n"
    "        gr.fill();\n"
    "      } catch (e) {}\n"
    "    }\n"
    "    if (parent && parent.addChild) parent.addChild(n);\n"
    "    return n;\n"
    "  }\n"
    "  function makeText(cc, parent, s, size, x, y, w, h, color) {\n"
    "    var n = mkNode(cc, 'bb_txt');\n"
    "    setAnchor(cc, n, 0.5, 0.5);\n"
    "    setSize(cc, n, w, h);\n"
    "    setXY(cc, n, x, y);\n"
    "    setLayer(cc, n);\n"
    "    var l = null;\n"
    "    try { if (cc.Label) l = n.addComponent(cc.Label); } catch (e) {}\n"
    "    if (l) {\n"
    "      try { l.string = s; } catch (e) {}\n"
    "      try { l.fontSize = size; l.lineHeight = size + 2; } catch (e) {}\n"
    "      try {\n"
    "        var HA = null;\n"
    "        if (cc.Label && cc.Label.HorizontalAlign) HA = cc.Label.HorizontalAlign;\n"
    "        else if (cc.HorizontalTextAlignment) HA = cc.HorizontalTextAlignment;\n"
    "        if (HA) {\n"
    "          l.horizontalAlign = HA.CENTER;\n"
    "          try { l.verticalAlign = HA.CENTER; } catch (e) {}\n"
    "        }\n"
    "      } catch (e) {}\n"
    "      try { l.color = color || new cc.Color(255, 255, 255, 255); } catch (e) {}\n"
    "    }\n"
    "    if (parent && parent.addChild) parent.addChild(n);\n"
    "    return { node: n, label: l };\n"
    "  }\n"
    "  function layout(cc) {\n"
    "    if (!panel || !panel.isValid) return;\n"
    "    try {\n"
    "      var vs = visSize(cc);\n"
    "      var pp = getXY(cc, panel);\n"
    "      var W = collapsed ? 60 : 236, H = 46;\n"
    "      setSize(cc, panel, W, H);\n"
    "      var nx = Math.max(70, Math.min((vs.width || 960) - 70, pp.x));\n"
    "      var ny = Math.max(50, Math.min((vs.height || 640) - 50, pp.y));\n"
    "      setXY(cc, panel, nx, ny);\n"
    "      var kids = (panel.children || []).slice();\n"
    "      try { if (panel.removeAllChildren) panel.removeAllChildren(); } catch (e) {}\n"
    "      for (var i = 0; i < kids.length; i++) { try { kids[i].destroy(); } catch (e) {} }\n"
    "\n"
    "      makeBox(cc, panel, W, H, 0, 0, 12, 18, 24, 225);\n"
    "      lblComp = null;\n"
    "      if (collapsed) {\n"
    "        var openBtn = makeBox(cc, panel, 50, 38, 0, 0, 28, 150, 40, 255);\n"
    "        makeText(cc, openBtn, 'SPD', 15, 0, 0, 50, 38, new cc.Color(255, 255, 255, 255));\n"
    "        bindBtn(cc, openBtn, function(){ collapsed = false; layout(cc); });\n"
    "      } else {\n"
    "        var minus = makeBox(cc, panel, 40, 36, -92, 0, 44, 52, 62, 255);\n"
    "        makeText(cc, minus, '-', 24, 0, 0, 40, 36, new cc.Color(255, 255, 255, 255));\n"
    "        bindBtn(cc, minus, function(){ setSpeed(SP - 0.25); }, function(){ setSpeed(SP - 0.25); });\n"
    "\n"
    "        var t = makeText(cc, panel, fmtSpeed(SP), 18, -22, 0, 104, 36, new cc.Color(120, 255, 160, 255));\n"
    "        lblComp = t.label;\n"
    "\n"
    "        var plus = makeBox(cc, panel, 40, 36, 46, 0, 44, 52, 62, 255);\n"
    "        makeText(cc, plus, '+', 24, 0, 0, 40, 36, new cc.Color(255, 255, 255, 255));\n"
    "        bindBtn(cc, plus, function(){ setSpeed(SP + 0.25); }, function(){ setSpeed(SP + 0.25); });\n"
    "\n"
    "        var fold = makeBox(cc, panel, 40, 36, 91, 0, 60, 60, 70, 255);\n"
    "        makeText(cc, fold, 'v', 20, 0, 0, 40, 36, new cc.Color(255, 255, 255, 255));\n"
    "        bindBtn(cc, fold, function(){ collapsed = true; layout(cc); });\n"
    "      }\n"
    "      setLayerTree(cc, panel);\n"
    "    } catch (e) { dbg.err = 'layout:' + (e && e.message); }\n"
    "  }\n"
    "  function buildPanel(cc) {\n"
    "    if (panel && panel.isValid) return;\n"
    "    panel = null; lblComp = null;\n"
    "    var scene = curScene(cc);\n"
    "    if (!scene) return;\n"
    "    var parent = findCanvas(cc, scene) || scene;\n"
    "    try {\n"
    "      var vs = visSize(cc);\n"
    "      panel = mkNode(cc, 'BB_SpeedPanel');\n"
    "      setAnchor(cc, panel, 0.5, 0.5);\n"
    "      setLayer(cc, panel);\n"
    "      if (parent.addChild) parent.addChild(panel);\n"
    "      try { if (panel.setSiblingIndex && parent.children) panel.setSiblingIndex(parent.children.length - 1); } catch (e) {}\n"
    "      setXY(cc, panel, (vs.width || 960) - 150, (vs.height || 640) - 56);\n"
    "      setSize(cc, panel, 236, 46);\n"
    "      var dragging = false, lastX = 0, lastY = 0;\n"
    "      var ET = cc.Node.EventType;\n"
    "      try {\n"
    "        panel.on(ET.TOUCH_START, function(e) {\n"
    "          stopEv(e);\n"
    "          dragging = true;\n"
    "          var loc = evLoc(e);\n"
    "          lastX = loc.x; lastY = loc.y;\n"
    "        }, panel);\n"
    "        panel.on(ET.TOUCH_MOVE, function(e) {\n"
    "          if (!dragging) return;\n"
    "          stopEv(e);\n"
    "          var loc = evLoc(e);\n"
    "          var p = getXY(cc, panel);\n"
    "          setXY(cc, panel, p.x + (loc.x - lastX), p.y + (loc.y - lastY));\n"
    "          lastX = loc.x; lastY = loc.y;\n"
    "        }, panel);\n"
    "        panel.on(ET.TOUCH_END, function(e){ stopEv(e); dragging = false; }, panel);\n"
    "        panel.on(ET.TOUCH_CANCEL, function(e){ stopEv(e); dragging = false; }, panel);\n"
    "      } catch (e) {}\n"
    "      panelScene = scene;\n"
    "      layout(cc);\n"
    "      dbg.panel = 1;\n"
    "    } catch (e) {\n"
    "      dbg.err = 'build:' + (e && e.message);\n"
    "      try { if (panel) panel.destroy(); } catch (x) {}\n"
    "      panel = null;\n"
    "    }\n"
    "  }\n"
    "  function tryInit() {\n"
    "    try {\n"
    "      if (!CC) CC = getCC();\n"
    "      if (!CC) return;\n"
    "      dbg.cc = 1;\n"
    "      dbg.v3 = isV3(CC) ? 1 : 0;\n"
    "      var sc = curScene(CC);\n"
    "      if (!sc) return;\n"
    "      if (panel && panel.isValid) {\n"
    "        if (panelScene === sc) return;\n"
    "        try { panel.destroy(); } catch (e) {}\n"
    "        panel = null; lblComp = null;\n"
    "      }\n"
    "      buildPanel(CC);\n"
    "    } catch (e) { dbg.err = 'try:' + (e && e.message); }\n"
    "  }\n"
    "  tryInit();\n"
    "  if (G.setInterval) initTimer = G.setInterval(tryInit, 500);\n"
    "})();\n"
    ""
    "";

static const NSUInteger kGateMin = 4000000;
static const NSUInteger kGateMax = 20000000;
static const NSUInteger kStrGateMin = 5000000;

static void BBBuildPatterns(void) {
    // P1: i.gmssbo6q=function(e){return;           }
    //     前 22 字节原样 + "{return;"(8) + 11 空格 + "}"(1) = 42
    memcpy(gP1N, kP1, 22);
    memcpy(gP1N + 22, "{return;", 8);
    memset(gP1N + 30, ' ', 11);
    gP1N[41] = '}';
    gP1N[42] = 0;
    // P2: !e||!0 + 20 空格 = 26
    memcpy(gP2N, "!e||!0", 6);
    memset(gP2N + 6, ' ', 20);
    gP2N[26] = 0;
}

// ---------------- 崩溃捕获 ----------------
static void BBWriteRaw(const char *buf, int n) {
    if (!gBBCrashPath[0] || n <= 0) return;
    int fd = open(gBBCrashPath, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd >= 0) {
        ssize_t w = write(fd, buf, (size_t)n);
        (void)w;
        close(fd);
    }
}

static void BBSigHandler(int sig, siginfo_t *info, void *ucontext) {
    (void)ucontext;
    char buf[4096];
    int n = 0;
    n += snprintf(buf + n, sizeof(buf) - (size_t)n,
                  "\n=== CRASH sig=%d addr=%p pid=%d ===\n", sig, info ? info->si_addr : NULL, getpid());
    void *bt[40];
    int cnt = backtrace(bt, 40);
    for (int i = 0; i < cnt && n < 3800; i++) {
        Dl_info di;
        memset(&di, 0, sizeof(di));
        const char *name = "?";
        unsigned long off = 0;
        if (dladdr(bt[i], &di) && di.dli_fname) {
            const char *slash = strrchr(di.dli_fname, '/');
            name = slash ? slash + 1 : di.dli_fname;
            off = (unsigned long)((uintptr_t)bt[i] - (uintptr_t)di.dli_fbase);
        }
        n += snprintf(buf + n, sizeof(buf) - (size_t)n, "#%02d %s+0x%lx\n", i, name, off);
    }
    BBWriteRaw(buf, n);
    signal(sig, SIG_DFL);
    raise(sig);
}

static void BBUncaughtHandler(NSException *e) {
    @try {
        NSString *s = [NSString stringWithFormat:@"\n=== EXC %@: %@\n%@\n", e.name, e.reason, e.callStackSymbols];
        NSData *d = [s dataUsingEncoding:NSUTF8StringEncoding];
        if (d.length < 3500) BBWriteRaw((const char *)d.bytes, (int)d.length);
    } @catch (NSException *x) { }
}

static char gBBAltStack[65536];

static void BBInstallCrashHandler(void) {
    stack_t ss;
    memset(&ss, 0, sizeof(ss));
    ss.ss_sp = gBBAltStack;
    ss.ss_size = sizeof(gBBAltStack);
    ss.ss_flags = 0;
    sigaltstack(&ss, NULL);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = BBSigHandler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGABRT, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
    sigaction(SIGILL, &sa, NULL);
    sigaction(SIGTRAP, &sa, NULL);
    NSSetUncaughtExceptionHandler(&BBUncaughtHandler);
}

// ---------------- 基础工具 ----------------
static void BBLog(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[BanBypass] %@", msg);
    @synchronized (gBBLock) {
        if (!gBBLogPath) return;
        NSString *line = [NSString stringWithFormat:@"[%@] %@\n", [NSDate date], msg];
        NSData *ld = [line dataUsingEncoding:NSUTF8StringEncoding];
        NSFileManager *fm = [NSFileManager defaultManager];
        if (![fm fileExistsAtPath:gBBLogPath]) [fm createFileAtPath:gBBLogPath contents:nil attributes:nil];
        NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:gBBLogPath];
        if (fh) {
            @try {
                [fh seekToEndOfFile];
                [fh writeData:ld];
            } @catch (NSException *e) { }
            [fh closeFile];
        }
    }
}

static const void *BBMemmem(const void *hay, size_t hlen, const void *nee, size_t nlen) {
    if (!hay || !nee || nlen == 0 || hlen < nlen) return NULL;
    const uint8_t *h = (const uint8_t *)hay;
    const uint8_t *nd = (const uint8_t *)nee;
    size_t lim = hlen - nlen + 1;
    for (size_t i = 0; i < lim; i++) {
        if (h[i] == nd[0] && memcmp(h + i, nd, nlen) == 0) return h + i;
    }
    return NULL;
}

// 核心：对 p 指向的 n 字节 JS 明文做 P1/P2 等长改写（调用方保证 p 可写、n 在门限内）
// 返回：1 = 本次发生改写；2 = 已是补丁态；0 = 不是目标 JS；-1 = 异常（P1 改了但 P2 异常）
static int BBPatchMem(uint8_t *p, NSUInteger n) {
    if (!p || n < kGateMin || n > kGateMax) return 0;

    // ---- P1: gmssbo6q 函数体 → return; ----
    uint8_t *hit1 = NULL;
    if (n > kP1Off + kP1Len && memcmp(p + kP1Off, kP1, kP1Len) == 0) {
        hit1 = p + kP1Off;
    } else if (!(n > kP1Off + kP1Len && memcmp(p + kP1Off, gP1N, kP1Len) == 0)) {
        if (BBMemmem(p, n, kP1, kP1Len) == NULL) {
            // 既不是 P1 原串也不是已打补丁态 → 不是目标 JS
            return 0;
        }
        hit1 = (uint8_t *)BBMemmem(p, n, kP1, kP1Len);
    }
    if (hit1) memcpy(hit1, gP1N, kP1Len);

    // ---- P2: openid_ban 判定 → 恒真 ----
    int changed = hit1 ? 1 : 0;
    uint8_t *hit2 = NULL;
    if (n > kP2Off + kP2Len && memcmp(p + kP2Off, kP2, kP2Len) == 0) {
        hit2 = p + kP2Off;
    } else if (!(n > kP2Off + kP2Len && memcmp(p + kP2Off, gP2N, kP2Len) == 0)) {
        hit2 = (uint8_t *)BBMemmem(p, n, kP2, kP2Len);
    }
    if (hit2) {
        memcpy(hit2, gP2N, kP2Len);
        changed = 1;
    }
    if (changed) return 1;
    // P1 已是补丁态且 P2 也已是补丁态（或找不到原串）
    return 2;
}

// v30: NSData 路径恢复 v27 的原地等长改写（不 append、不换对象、不改长度）
static id BBTryPatchData(NSString *tag, id r) {
    @try {
        if (![r isKindOfClass:[NSData class]]) return r;
        NSData *d = (NSData *)r;
        NSUInteger n = d.length;
        if (n < kGateMin || n > kGateMax) return r;

        if ([d isKindOfClass:[NSMutableData class]]) {
            uint8_t *p = (uint8_t *)[(NSMutableData *)d mutableBytes];
            if (!p) return r;
            int res = BBPatchMem(p, n);
            if (res == 1) {
                gBBPatchCnt++;
                BBLog(@"[patch] %@ NSMutableData 原地改写成功 len=%lu (总次数=%d)",
                      tag, (unsigned long)n, gBBPatchCnt);
            }
            return r;
        }
        const uint8_t *raw = (const uint8_t *)d.bytes;
        if (!raw) return r;
        // 粗筛：只拷贝确实命中原串的不可变 NSData（已是补丁态则跳过）
        if (BBMemmem(raw, n, kP1, kP1Len) == NULL && BBMemmem(raw, n, kP2, kP2Len) == NULL) return r;
        NSMutableData *m = [d mutableCopy];
        if (!m) return r;
        uint8_t *p = (uint8_t *)[m mutableBytes];
        if (!p) return r;
        int res = BBPatchMem(p, n);
        if (res == 1) {
            gBBPatchCnt++;
            BBLog(@"[patch] %@ %@ → NSMutableData 副本改写成功 len=%lu (总次数=%d)",
                  tag, NSStringFromClass([d class]), (unsigned long)n, gBBPatchCnt);
            return m;
        }
        return r;
    } @catch (NSException *e) { return r; }
}

// v30: NSString 路径保持 v27 行为（只做 P1/P2 等长改写，不追加）
static id BBTryPatchString(NSString *tag, id r) {
    @try {
        if (![r isKindOfClass:[NSString class]]) return r;
        NSString *s = (NSString *)r;
        if (s.length < kStrGateMin || s.length > kGateMax) return r;
        const char *u = s.UTF8String;
        if (!u) return r;
        NSUInteger n = strlen(u);
        if (n < kGateMin || n > kGateMax) return r;
        if (BBMemmem((const uint8_t *)u, n, kP1, kP1Len) == NULL &&
            BBMemmem((const uint8_t *)u, n, kP2, kP2Len) == NULL) return r;
        char *buf = (char *)malloc(n);
        if (!buf) return r;
        memcpy(buf, u, n);
        int res = BBPatchMem((uint8_t *)buf, n);
        id out = r;
        if (res == 1) {
            NSString *ns = [[NSString alloc] initWithBytes:buf length:n encoding:NSUTF8StringEncoding];
            if (ns) {
                gBBPatchCnt++;
                out = ns;
                BBLog(@"[patch] %@ NSString 副本改写成功 len=%lu (总次数=%d)",
                      tag, (unsigned long)n, gBBPatchCnt);
            }
        }
        free(buf);
        return out;
    } @catch (NSException *e) { return r; }
}

// ---------------- v30: JavaScriptCore 层注入（不改 game.js 长度） ----------------
typedef const struct OpaqueJSString *BBJSStringRef;
typedef const struct OpaqueJSContext *BBJSContextRef;
typedef const struct OpaqueJSValue *BBJSValueRef;
typedef unsigned short BBJSChar;
extern BBJSStringRef JSStringCreateWithUTF8CString(const char *string);
extern BBJSStringRef JSStringCreateWithCharacters(const BBJSChar *chars, size_t length);
extern BBJSValueRef JSEvaluateScript(BBJSContextRef ctx, BBJSStringRef script, BBJSValueRef thisObject,
                                     BBJSStringRef sourceURL, int startingLineNumber, BBJSValueRef *exception);

static void *gBBJSCHandle = NULL;
static BBJSStringRef (*gBBRealUTF8)(const char *) = NULL;
static BBJSStringRef (*gBBRealChars)(const BBJSChar *, size_t) = NULL;
static BBJSValueRef (*gBBRealEval)(BBJSContextRef, BBJSStringRef, BBJSValueRef, BBJSStringRef, int, BBJSValueRef *) = NULL;
static size_t (*gBBStrLen)(BBJSStringRef) = NULL;
static const BBJSChar *(*gBBStrChars)(BBJSStringRef) = NULL;
static void (*gBBStrRelease)(BBJSStringRef) = NULL;
static int gBBJSCLogged = 0;
static int gBBJscEvalLogged = 0;

static void BBJSCInit(void) {
    if (!gBBRealUTF8) {
        gBBJSCHandle = dlopen("/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore", RTLD_LAZY | RTLD_GLOBAL);
        if (gBBJSCHandle) {
            gBBRealUTF8 = (BBJSStringRef (*)(const char *))dlsym(gBBJSCHandle, "JSStringCreateWithUTF8CString");
            gBBRealChars = (BBJSStringRef (*)(const BBJSChar *, size_t))dlsym(gBBJSCHandle, "JSStringCreateWithCharacters");
            gBBRealEval = (BBJSValueRef (*)(BBJSContextRef, BBJSStringRef, BBJSValueRef, BBJSStringRef, int, BBJSValueRef *))dlsym(gBBJSCHandle, "JSEvaluateScript");
            gBBStrLen = (size_t (*)(BBJSStringRef))dlsym(gBBJSCHandle, "JSStringGetLength");
            gBBStrChars = (const BBJSChar *(*)(BBJSStringRef))dlsym(gBBJSCHandle, "JSStringGetCharactersPtr");
            gBBStrRelease = (void (*)(BBJSStringRef))dlsym(gBBJSCHandle, "JSStringRelease");
        }
    }
    if (!gBBJSCLogged) {
        gBBJSCLogged = 1;
        BBLog(@"[jsc] init handle=%p utf8=%p chars=%p eval=%p slen=%p schars=%p",
              gBBJSCHandle, gBBRealUTF8, gBBRealChars, gBBRealEval, gBBStrLen, gBBStrChars);
    }
}

// 生成「P1/P2 补丁 + 末尾追加 bootstrap」的 UTF-8 缓冲；返回 malloc 内存（调用方 free），*outLen 为长度
static char *BBMakePatchedJS(const uint8_t *raw, size_t n, size_t *outLen) {
    if (!raw || n < (size_t)kGateMin || n > (size_t)kGateMax) return NULL;
    if (BBMemmem(raw, n, "__bbSpeedBoot", 14) != NULL) return NULL;
    if (BBMemmem(raw, n, "gmssbo6q", 8) == NULL && BBMemmem(raw, n, "__tt_define__", 14) == NULL) return NULL;
    size_t blen = strlen(kBBBootstrap);
    char *buf = (char *)malloc(n + blen + 2);
    if (!buf) return NULL;
    memcpy(buf, raw, n);
    int res = BBPatchMem((uint8_t *)buf, n);
    size_t off = n;
    if (off == 0 || buf[off - 1] != '\n') buf[off++] = '\n';
    memcpy(buf + off, kBBBootstrap, blen);
    off += blen;
    buf[off] = 0;
    *outLen = off;
    gBBJscHits++;
    if (gBBJscHits <= 8) {
        BBLog(@"[jsc] patch+boot raw=%zu res=%d → out=%zu (jscHits=%d)", n, res, off, gBBJscHits);
    }
    return buf;
}

static BBJSStringRef BBJSC_UTF8(const char *str) {
    if (!gBBRealUTF8) BBJSCInit();
    if (!gBBRealUTF8) return NULL;
    if (str) {
        size_t n = strlen(str);
        if (n >= (size_t)kGateMin && n <= (size_t)kGateMax) {
            size_t outLen = 0;
            char *buf = BBMakePatchedJS((const uint8_t *)str, n, &outLen);
            if (buf) {
                BBJSStringRef out = gBBRealUTF8(buf);
                free(buf);
                if (out) return out;
            }
        }
    }
    return gBBRealUTF8(str);
}

static const BBJSChar *BBMemmemU16(const BBJSChar *p, size_t n, const char *ascii) {
    size_t m = strlen(ascii);
    if (m == 0 || m >= 64 || n < m) return NULL;
    BBJSChar pat[64];
    for (size_t i = 0; i < m; i++) pat[i] = (BBJSChar)(unsigned char)ascii[i];
    size_t pb = m * 2;
    const uint8_t *h = (const uint8_t *)p;
    size_t total = n * 2;
    for (size_t i = 0; i + pb <= total; i += 2) {
        if (h[i] == ((const uint8_t *)pat)[0] && memcmp(h + i, pat, pb) == 0) return p + (i / 2);
    }
    return NULL;
}

// UTF-16 源码 → 打补丁 + 追加 bootstrap → 新 JSString（返回 NULL 表示无需处理）
static BBJSStringRef BBPatchU16AndMakeJSString(const BBJSChar *chars, size_t length) {
    if (!gBBRealUTF8 || !chars) return NULL;
    // 粗筛：UTF-16 中必须含 game.js 特征串，且尚未追加 bootstrap
    if (BBMemmemU16(chars, length, "__bbSpeedBoot") != NULL) return NULL;
    if (BBMemmemU16(chars, length, "gmssbo6q") == NULL) return NULL;
    BBJSStringRef result = NULL;
    @autoreleasepool {
        NSData *d16 = [NSData dataWithBytesNoCopy:(void *)chars length:length * 2 freeWhenDone:NO];
        NSString *s16 = [[NSString alloc] initWithData:d16 encoding:NSUTF16LittleEndianStringEncoding];
        NSData *u8 = [s16 dataUsingEncoding:NSUTF8StringEncoding];
        if (u8 && u8.length > 0) {
            size_t outLen = 0;
            char *buf = BBMakePatchedJS((const uint8_t *)u8.bytes, u8.length, &outLen);
            if (buf) {
                result = gBBRealUTF8(buf);
                free(buf);
            }
        }
    }
    return result;
}

static BBJSStringRef BBJSC_Chars(const BBJSChar *chars, size_t length) {
    if (!gBBRealChars) BBJSCInit();
    if (!gBBRealChars) return NULL;
    if (chars && length >= (size_t)kGateMin && length <= (size_t)kGateMax) {
        BBJSStringRef out = BBPatchU16AndMakeJSString(chars, length);
        if (out) return out;
    }
    return gBBRealChars(chars, length);
}

// v31 兜底：任何走 JSEvaluateScript 的大脚本（不论 JSString 由哪个 API 创建）都能注入
static BBJSValueRef BBJSC_Eval(BBJSContextRef ctx, BBJSStringRef script, BBJSValueRef thisObject,
                               BBJSStringRef sourceURL, int startingLineNumber, BBJSValueRef *exception) {
    if (!gBBRealEval) BBJSCInit();
    if (!gBBRealEval) return NULL;
    if (script && gBBStrLen && gBBStrChars) {
        size_t len = gBBStrLen(script);
        if (len >= (size_t)kGateMin && len <= (size_t)kGateMax) {
            const BBJSChar *chars = gBBStrChars(script);
            if (chars) {
                BBJSStringRef patched = BBPatchU16AndMakeJSString(chars, len);
                if (patched) {
                    if (!gBBJscEvalLogged) {
                        gBBJscEvalLogged = 1;
                        BBLog(@"[jsc] eval-hit len=%zu (jscHits=%d)", len, gBBJscHits);
                    }
                    BBJSValueRef r = gBBRealEval(ctx, patched, thisObject, sourceURL, startingLineNumber, exception);
                    if (gBBStrRelease) gBBStrRelease(patched);
                    return r;
                }
            }
        }
    }
    return gBBRealEval(ctx, script, thisObject, sourceURL, startingLineNumber, exception);
}

#define BB_INTERPOSE(replacement, replacee) \
    __attribute__((used)) static struct { const void *replacement; const void *replacee; } \
    _bb_interpose_##replacee __attribute__((section("__DATA,__interpose"))) = { \
        (const void *)(unsigned long)&replacement, (const void *)(unsigned long)&replacee };

BB_INTERPOSE(BBJSC_UTF8, JSStringCreateWithUTF8CString)
BB_INTERPOSE(BBJSC_Chars, JSStringCreateWithCharacters)
BB_INTERPOSE(BBJSC_Eval, JSEvaluateScript)

// 统一参数入口：NSString / NSData 都能处理（v31：首次遇到 4~20MB 大对象时记一条 [arg]，便于定位真实脚本入口）
static id BBTryPatchArg(NSString *tag, id obj) {
    if (!obj) return obj;
    @try {
        NSUInteger len = 0;
        if ([obj isKindOfClass:[NSString class]]) len = [(NSString *)obj length];
        else if ([obj isKindOfClass:[NSData class]]) len = [(NSData *)obj length];
        if (len >= kGateMin && len <= kGateMax) {
            static int sArgLog = 0;
            int n = 0;
            @synchronized (gBBLock) { n = ++sArgLog; }
            if (n <= 12) BBLog(@"[arg] tag=%@ cls=%@ len=%lu", tag, NSStringFromClass([obj class]), (unsigned long)len);
        }
    } @catch (NSException *e) { }
    if ([obj isKindOfClass:[NSString class]]) return BBTryPatchString(tag, obj);
    if ([obj isKindOfClass:[NSData class]]) return BBTryPatchData(tag, obj);
    return obj;
}

// ---------------- hooks ----------------
static BOOL BBHookOne(const char *clsName, const char *selName, IMP hook, void **origOut) {
    if (*origOut != NULL) return YES;
    Class c = objc_getClass(clsName);
    if (!c) return NO;
    SEL sel = sel_registerName(selName);
    Method m = class_getInstanceMethod(c, sel);
    if (!m) return NO;
    *origOut = (void *)method_setImplementation(m, hook);
    gBBHookOK++;
    return YES;
}

// 1) BDPPkgFileDecrypter -decryptFileWithName:data:  （返回完整明文 8.9MB）
static id (*gO_dec)(id, SEL, id, id) = NULL;
static id BBH_dec(id self, SEL _cmd, id name, id data) {
    id r = gO_dec ? gO_dec(self, _cmd, name, data) : nil;
    @try { r = BBTryPatchData(@"dec", r); } @catch (NSException *e) { }
    return r;
}

// 2) BDPODRXLoader -getDataWithFilePath:offset:size:error:  （返回完整明文给 JS 运行时）
static id (*gO_Lgd)(id, SEL, id, unsigned long long, unsigned long long, NSError **) = NULL;
static id BBH_Lgd(id self, SEL _cmd, id path, unsigned long long off, unsigned long long size, NSError **err) {
    id r = gO_Lgd ? gO_Lgd(self, _cmd, path, off, size, err) : nil;
    @try {
        if ([r isKindOfClass:[NSData class]]) {
            NSUInteger n = [(NSData *)r length];
            if (n >= kGateMin && n <= kGateMax) gBBBigReads++;
        }
        r = BBTryPatchData(@"L.gd", r);
    } @catch (NSException *e) { }
    return r;
}

// 3) 脚本执行入口兜底（只对超大参数做检查；每个方法纯透传语义不变）
static id (*gO_rtEval)(id, SEL, id, id) = NULL;
static id BBH_rtEval(id self, SEL _cmd, id script, id completion) {
    id s2 = script;
    @try { s2 = BBTryPatchArg(@"rt.eval", script); } @catch (NSException *e) { s2 = script; }
    return gO_rtEval ? gO_rtEval(self, _cmd, s2, completion) : nil;
}
static void (*gO_rtLoad)(id, SEL, id, id, id) = NULL;
static void BBH_rtLoad(id self, SEL _cmd, id script, id fileSource, id completion) {
    id s2 = script;
    @try { s2 = BBTryPatchArg(@"rt.load", script); } @catch (NSException *e) { s2 = script; }
    if (gO_rtLoad) gO_rtLoad(self, _cmd, s2, fileSource, completion);
}
static void (*gO_rtTryLoad)(id, SEL, id, id, id) = NULL;
static void BBH_rtTryLoad(id self, SEL _cmd, id script, id fileSource, id completion) {
    id s2 = script;
    @try { s2 = BBTryPatchArg(@"rt.tryLoad", script); } @catch (NSException *e) { s2 = script; }
    if (gO_rtTryLoad) gO_rtTryLoad(self, _cmd, s2, fileSource, completion);
}

// BDPJCContext / BDPQJContext: evaluateScript:withSourceURL: 与 evaluateScript:
static id (*gO_jcEval)(id, SEL, id, id) = NULL;
static id BBH_jcEval(id self, SEL _cmd, id script, id url) {
    id s2 = script;
    @try { s2 = BBTryPatchArg(@"jc.eval", script); } @catch (NSException *e) { s2 = script; }
    return gO_jcEval ? gO_jcEval(self, _cmd, s2, url) : nil;
}
static id (*gO_jcEval1)(id, SEL, id) = NULL;
static id BBH_jcEval1(id self, SEL _cmd, id script) {
    id s2 = script;
    @try { s2 = BBTryPatchArg(@"jc.eval1", script); } @catch (NSException *e) { s2 = script; }
    return gO_jcEval1 ? gO_jcEval1(self, _cmd, s2) : nil;
}
static id (*gO_qjEval)(id, SEL, id, id) = NULL;
static id BBH_qjEval(id self, SEL _cmd, id script, id url) {
    id s2 = script;
    @try { s2 = BBTryPatchArg(@"qj.eval", script); } @catch (NSException *e) { s2 = script; }
    return gO_qjEval ? gO_qjEval(self, _cmd, s2, url) : nil;
}
static id (*gO_qjEval1)(id, SEL, id) = NULL;
static id BBH_qjEval1(id self, SEL _cmd, id script) {
    id s2 = script;
    @try { s2 = BBTryPatchArg(@"qj.eval1", script); } @catch (NSException *e) { s2 = script; }
    return gO_qjEval1 ? gO_qjEval1(self, _cmd, s2) : nil;
}

// BDPWKGamePage / BDPWebViewPage / BDPAnnieViewPage evaluateScript:completion:
static void (*gO_wkEval)(id, SEL, id, id) = NULL;
static void BBH_wkEval(id self, SEL _cmd, id script, id completion) {
    id s2 = script;
    @try { s2 = BBTryPatchArg(@"wk.eval", script); } @catch (NSException *e) { s2 = script; }
    if (gO_wkEval) gO_wkEval(self, _cmd, s2, completion);
}
static void (*gO_wvEval)(id, SEL, id, id) = NULL;
static void BBH_wvEval(id self, SEL _cmd, id script, id completion) {
    id s2 = script;
    @try { s2 = BBTryPatchArg(@"wv.eval", script); } @catch (NSException *e) { s2 = script; }
    if (gO_wvEval) gO_wvEval(self, _cmd, s2, completion);
}
static void (*gO_anEval)(id, SEL, id, id) = NULL;
static void BBH_anEval(id self, SEL _cmd, id script, id completion) {
    id s2 = script;
    @try { s2 = BBTryPatchArg(@"an.eval", script); } @catch (NSException *e) { s2 = script; }
    if (gO_anEval) gO_anEval(self, _cmd, s2, completion);
}

// BusinessEngine evaluateScript:pageID:dest:completion:
#define BB_ENGINE(NAME, TAG) \
static void (*gO_##NAME##_eval)(id, SEL, id, long long, unsigned long long, id) = NULL; \
static void BBH_##NAME##_eval(id self, SEL _cmd, id script, long long pageID, unsigned long long dest, id completion) { \
    id s2 = script; \
    @try { s2 = BBTryPatchArg(@TAG, script); } @catch (NSException *e) { s2 = script; } \
    if (gO_##NAME##_eval) gO_##NAME##_eval(self, _cmd, s2, pageID, dest, completion); \
}

BB_ENGINE(BDPNativeGameBusinessEngine, "engN")
BB_ENGINE(BDPWKGameBusinessEngine, "engW")
BB_ENGINE(BDPStarkBusinessEngine, "engS")
BB_ENGINE(BDPInteractGameBusinessEngine, "engI")
BB_ENGINE(BDPAnnieAppBusinessEngine, "engA")

static void BBInstallHooksOnce(void) {
    @synchronized (gBBLock) {
        // 主路径：完整明文返回点
        BBHookOne("BDPPkgFileDecrypter", "decryptFileWithName:data:", (IMP)BBH_dec, (void **)&gO_dec);
        BBHookOne("BDPODRXLoader", "getDataWithFilePath:offset:size:error:", (IMP)BBH_Lgd, (void **)&gO_Lgd);
        // 兜底：脚本执行入口（只对超大参数生效）
        BBHookOne("BDPRuntime", "evaluateScript:completion:", (IMP)BBH_rtEval, (void **)&gO_rtEval);
        BBHookOne("BDPRuntime", "loadScript:withFileSource:completion:", (IMP)BBH_rtLoad, (void **)&gO_rtLoad);
        BBHookOne("BDPRuntime", "tryLoadScript:withFileSource:completion:", (IMP)BBH_rtTryLoad, (void **)&gO_rtTryLoad);
        BBHookOne("BDPJCContext", "evaluateScript:withSourceURL:", (IMP)BBH_jcEval, (void **)&gO_jcEval);
        BBHookOne("BDPJCContext", "evaluateScript:", (IMP)BBH_jcEval1, (void **)&gO_jcEval1);
        BBHookOne("BDPQJContext", "evaluateScript:withSourceURL:", (IMP)BBH_qjEval, (void **)&gO_qjEval);
        BBHookOne("BDPQJContext", "evaluateScript:", (IMP)BBH_qjEval1, (void **)&gO_qjEval1);
        BBHookOne("BDPWKGamePage", "evaluateScript:completion:", (IMP)BBH_wkEval, (void **)&gO_wkEval);
        BBHookOne("BDPWebViewPage", "evaluateScript:completion:", (IMP)BBH_wvEval, (void **)&gO_wvEval);
        BBHookOne("BDPAnnieViewPage", "evaluateScript:completion:", (IMP)BBH_anEval, (void **)&gO_anEval);
        BBHookOne("BDPNativeGameBusinessEngine", "evaluateScript:pageID:dest:completion:", (IMP)BBH_BDPNativeGameBusinessEngine_eval, (void **)&gO_BDPNativeGameBusinessEngine_eval);
        BBHookOne("BDPWKGameBusinessEngine", "evaluateScript:pageID:dest:completion:", (IMP)BBH_BDPWKGameBusinessEngine_eval, (void **)&gO_BDPWKGameBusinessEngine_eval);
        BBHookOne("BDPStarkBusinessEngine", "evaluateScript:pageID:dest:completion:", (IMP)BBH_BDPStarkBusinessEngine_eval, (void **)&gO_BDPStarkBusinessEngine_eval);
        BBHookOne("BDPInteractGameBusinessEngine", "evaluateScript:pageID:dest:completion:", (IMP)BBH_BDPInteractGameBusinessEngine_eval, (void **)&gO_BDPInteractGameBusinessEngine_eval);
        BBHookOne("BDPAnnieAppBusinessEngine", "evaluateScript:pageID:dest:completion:", (IMP)BBH_BDPAnnieAppBusinessEngine_eval, (void **)&gO_BDPAnnieAppBusinessEngine_eval);
    }
}

// ---------------- 状态汇总（每 10 秒一行） ----------------
static void BBTick(int n) {
    if (n <= 0) return;
    @try {
        int ok = 0, pc = 0, br = 0, jh = 0;
        @synchronized (gBBLock) { ok = gBBHookOK; pc = gBBPatchCnt; br = gBBBigReads; jh = gBBJscHits; }
        BBLog(@"[stat] up=%ld hooks=%d patches=%d bigReads=%d jscHits=%d",
              (long)(time(NULL) - gBBCtorTime), ok, pc, br, jh);
    } @catch (NSException *e) { }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10.0 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_LOW, 0), ^{
        BBTick(n - 1);
    });
}

__attribute__((constructor)) static void BBInit(void) {
    @autoreleasepool {
        gBBCtorTime = time(NULL);
        gBBLock = [[NSRecursiveLock alloc] init];
        BBBuildPatterns();
        NSFileManager *fm = [NSFileManager defaultManager];
        NSString *docs = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"];
        [fm createDirectoryAtPath:docs withIntermediateDirectories:YES attributes:nil error:nil];
        gBBLogPath = [docs stringByAppendingPathComponent:@"banbypass.log"];
        NSString *crashLog = [docs stringByAppendingPathComponent:@"banbypass_crash.log"];
        strncpy(gBBCrashPath, crashLog.UTF8String ?: "", sizeof(gBBCrashPath) - 1);
        BBInstallCrashHandler();
        NSBundle *b = [NSBundle mainBundle];
        BBLog(@"==== BanBypass v31 (in-place ban patch + JSC string/eval speed inject + Cocos3.x panel) loaded: pid=%d bundle=%@ ver=%@/%@ ====",
              getpid(), b.bundleIdentifier,
              [b objectForInfoDictionaryKey:@"CFBundleShortVersionString"],
              [b objectForInfoDictionaryKey:@"CFBundleVersion"]);
        BBJSCInit();
        BBInstallHooksOnce();
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            BBInstallHooksOnce();
            int ok = 0;
            @synchronized (gBBLock) { ok = gBBHookOK; }
            BBLog(@"hooks installed=%d (0.5s retry)", ok);
        });
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)), dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_LOW, 0), ^{
            BBInstallHooksOnce();
            int ok = 0;
            @synchronized (gBBLock) { ok = gBBHookOK; }
            BBLog(@"hooks installed=%d (2.0s retry)", ok);
            BBTick(300);
        });
    }
}
