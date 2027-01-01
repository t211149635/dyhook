// BanBypass.m v45 — iOS 汽水音乐《守了个桥》(appid tt818df7301e82d58b02)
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
#include <sys/time.h>
#include <dlfcn.h>
#include <time.h>
#include <mach/mach_time.h>
#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <mach-o/getsect.h>
#include <mach-o/fixup-chains.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <pthread.h>
#include <math.h>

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
    ";(function(){\n"
    "  var G = (typeof globalThis !== 'undefined') ? globalThis : (typeof window !== 'undefined' ? window : this);\n"
    "  if (G.__bbSpeedBoot) return;\n"
    "  G.__bbSpeedBoot = 1;\n"
    "\n"
    "  // ---------- 平滑虚拟时钟：只加速 JS 时间流，不做时间跳变 ----------\n"
    "  // performance.now 必须与原生值连续（Cocos 引擎在 game.js 之前已取过原生时钟），\n"
    "  // 否则首帧 dt 会变成大负数导致卡死在加载 100%。\n"
    "  var SP = 1;\n"
    "  try {\n"
    "    var sv = parseFloat(G.localStorage && G.localStorage.getItem('bb_speed'));\n"
    "    if (sv >= 0.25 && sv <= 8) SP = sv;\n"
    "  } catch (e) {}\n"
    "  var realDate = Date.now.bind(Date);\n"
    "  var perfObj = (typeof performance !== 'undefined') ? performance : (G.performance || null);\n"
    "  var realPerf = (perfObj && perfObj.now) ? perfObj.now.bind(perfObj) : null;\n"
    "\n"
    "  var rDateLast = realDate(), vDate = rDateLast;\n"
    "  var rPerf0 = realPerf ? realPerf() : 0;\n"
    "  var rPerfLast = rPerf0, vPerf = rPerf0;\n"
    "  function tick() {\n"
    "    var r = realDate(), dt = r - rDateLast;\n"
    "    if (dt < 0) dt = 0;\n"
    "    if (dt > 500) dt = 500;   // 后台唤醒/卡顿时不产生时间跳变\n"
    "    rDateLast = r;\n"
    "    vDate += dt * SP;\n"
    "    if (realPerf) {\n"
    "      var p = realPerf(), dp = p - rPerfLast;\n"
    "      if (dp < 0) dp = 0;\n"
    "      if (dp > 500) dp = 500;\n"
    "      rPerfLast = p;\n"
    "      vPerf += dp * SP;\n"
    "    }\n"
    "  }\n"
    "  function defProp(obj, key, fn) {\n"
    "    if (!obj) return;\n"
    "    try { obj[key] = fn; } catch (e) {}\n"
    "    try {\n"
    "      if (obj[key] !== fn) Object.defineProperty(obj, key, { configurable: true, writable: true, enumerable: false, value: fn });\n"
    "    } catch (e) {}\n"
    "  }\n"
    "  defProp(Date, 'now', function(){ tick(); return Math.floor(vDate); });\n"
    "  if (perfObj) defProp(perfObj, 'now', function(){ tick(); return vPerf; });\n"
    "  var raf = G.requestAnimationFrame ? G.requestAnimationFrame.bind(G) : null;\n"
    "  if (raf) {\n"
    "    defProp(G, 'requestAnimationFrame', function(cb) {\n"
    "      return raf(function() { tick(); return cb(vPerf); });\n"
    "    });\n"
    "  }\n"
    "\n"
    "  function clampSpeed(s) {\n"
    "    s = Number(s);\n"
    "    if (!isFinite(s)) s = 1;\n"
    "    return Math.round(Math.max(0.25, Math.min(8, s)) * 4) / 4;\n"
    "  }\n"
    "  function fmtSpeed(s) {\n"
    "    return 'SPD ' + (s === Math.floor(s) ? s.toFixed(0) : s.toFixed(2).replace(/0$/, '')) + 'x';\n"
    "  }\n"
    "  var lblComp = null;\n"
    "  function setSpeed(s) {\n"
    "    SP = clampSpeed(s);\n"
    "    G.__bbSpeed = SP;\n"
    "    try { G.localStorage && G.localStorage.setItem('bb_speed', String(SP)); } catch (e) {}\n"
    "    try { if (lblComp) lblComp.string = fmtSpeed(SP); } catch (e) {}\n"
    "    return SP;\n"
    "  }\n"
    "  G.__bbSetSpeed = setSpeed;\n"
    "  G.__bbGetSpeed = function(){ return SP; };\n"
    "  setSpeed(SP);\n"
    "\n"
    "  // ---------- 悬浮窗（Cocos Creator 3.x 为主，兼容 2.x） ----------\n"
    "  var CC = null, panel = null, panelScene = null, collapsed = false, holdTimer = null, initTimer = null;\n"
    "  var dbg = { boot: 1, cc: 0, panel: 0, v3: 0, err: '' };\n"
    "  G.__bbDbg = dbg;\n"
    "\n"
    "  function getCC() {\n"
    "    try {\n"
    "      if (G.cc && (G.cc.director || G.cc.view)) return G.cc;\n"
    "      if (G.cclegacy && (G.cclegacy.director || G.cclegacy.view)) return G.cclegacy;\n"
    "      if (G.System && G.System.get) {\n"
    "        var m = G.System.get('cc');\n"
    "        if (m && (m.director || m.view)) return m;\n"
    "      }\n"
    "    } catch (e) {}\n"
    "    return null;\n"
    "  }\n"
    "  function isV3(cc) {\n"
    "    try { return !!(cc.UITransform || (cc.Layers && cc.Layers.Enum)); } catch (e) { return false; }\n"
    "  }\n"
    "  function uiLayerOf(cc) {\n"
    "    try {\n"
    "      if (cc.Layers && cc.Layers.Enum) {\n"
    "        var v = cc.Layers.Enum.UI_2D;\n"
    "        if (typeof v === 'number') return v;\n"
    "      }\n"
    "    } catch (e) {}\n"
    "    return 1 << 25;\n"
    "  }\n"
    "  function ensureUT(cc, n) {\n"
    "    if (!isV3(cc)) return null;\n"
    "    try {\n"
    "      var UT = cc.UITransform;\n"
    "      if (!UT || !n) return null;\n"
    "      var ut = n.getComponent ? n.getComponent(UT) : null;\n"
    "      if (!ut && n.addComponent) ut = n.addComponent(UT);\n"
    "      return ut;\n"
    "    } catch (e) { return null; }\n"
    "  }\n"
    "  function mkNode(cc, name) {\n"
    "    var n = new cc.Node(name || '');\n"
    "    ensureUT(cc, n);\n"
    "    return n;\n"
    "  }\n"
    "  function setAnchor(cc, n, x, y) {\n"
    "    var ut = ensureUT(cc, n);\n"
    "    if (ut && ut.setAnchorPoint) { try { ut.setAnchorPoint(x, y); return; } catch (e) {} }\n"
    "    try { if (n.setAnchorPoint) n.setAnchorPoint(x, y); } catch (e) {}\n"
    "  }\n"
    "  function setSize(cc, n, w, h) {\n"
    "    var ut = ensureUT(cc, n);\n"
    "    if (ut && ut.setContentSize) { try { ut.setContentSize(w, h); return; } catch (e) {} }\n"
    "    try { if (n.setContentSize) n.setContentSize(w, h); } catch (e) {}\n"
    "  }\n"
    "  function setLayer(cc, n) {\n"
    "    if (!isV3(cc)) return;\n"
    "    try { n.layer = uiLayerOf(cc); } catch (e) {}\n"
    "  }\n"
    "  function setLayerTree(cc, n) {\n"
    "    setLayer(cc, n);\n"
    "    var ch = (n && n.children) || [];\n"
    "    for (var i = 0; i < ch.length; i++) setLayerTree(cc, ch[i]);\n"
    "  }\n"
    "  function getXY(cc, n) {\n"
    "    try {\n"
    "      if (n && n.getPosition) { var p = n.getPosition(); return { x: p.x, y: p.y }; }\n"
    "    } catch (e) {}\n"
    "    try { return { x: n.x || 0, y: n.y || 0 }; } catch (e2) { return { x: 0, y: 0 }; }\n"
    "  }\n"
    "  function setXY(cc, n, x, y) {\n"
    "    try { n.setPosition(x, y, 0); return; } catch (e) {}\n"
    "    try { n.setPosition(x, y); return; } catch (e2) {}\n"
    "    try { n.x = x; n.y = y; } catch (e3) {}\n"
    "  }\n"
    "  function curScene(cc) {\n"
    "    try {\n"
    "      if (cc.director) {\n"
    "        if (cc.director.getRunningScene) { var s = cc.director.getRunningScene(); if (s) return s; }\n"
    "        if (cc.director.getScene) { var s2 = cc.director.getScene(); if (s2) return s2; }\n"
    "      }\n"
    "    } catch (e) {}\n"
    "    return null;\n"
    "  }\n"
    "  function findCanvas(cc, scene) {\n"
    "    if (!scene) return null;\n"
    "    try {\n"
    "      var stack = [scene], guard = 0;\n"
    "      while (stack.length && guard++ < 4000) {\n"
    "        var n = stack.pop();\n"
    "        if (!n) continue;\n"
    "        try {\n"
    "          if (cc.Canvas && n.getComponent && n.getComponent(cc.Canvas)) return n;\n"
    "        } catch (e) {}\n"
    "        var ch = n.children || [];\n"
    "        for (var i = 0; i < ch.length; i++) stack.push(ch[i]);\n"
    "      }\n"
    "    } catch (e) {}\n"
    "    return null;\n"
    "  }\n"
    "  function visSize(cc) {\n"
    "    var v = null;\n"
    "    try { if (cc.view && cc.view.getVisibleSize) v = cc.view.getVisibleSize(); } catch (e) {}\n"
    "    if (!v || !v.width || !v.height) { try { if (cc.director && cc.director.getVisibleSize) v = cc.director.getVisibleSize(); } catch (e) {} }\n"
    "    if (!v || !v.width || !v.height) { try { if (cc.winSize && cc.winSize.width) v = cc.winSize; } catch (e) {} }\n"
    "    if (!v || !v.width || !v.height) { try { if (cc.screen && cc.screen.windowSize && cc.screen.windowSize.width) v = cc.screen.windowSize; } catch (e) {} }\n"
    "    if (!v || !v.width || !v.height) v = { width: 960, height: 640 };\n"
    "    return { width: v.width, height: v.height };\n"
    "  }\n"
    "  function stopEv(e) { try { e.stopPropagation(); } catch (err) {} }\n"
    "  function evLoc(e) {\n"
    "    try { if (e && e.getUILocation) return e.getUILocation(); } catch (err) {}\n"
    "    try { if (e && e.getLocation) return e.getLocation(); } catch (err) {}\n"
    "    return { x: 0, y: 0 };\n"
    "  }\n"
    "  function bindBtn(cc, node, onTap, onHold) {\n"
    "    try {\n"
    "      var ET = cc.Node.EventType;\n"
    "      node.on(ET.TOUCH_START, function(e) {\n"
    "        stopEv(e);\n"
    "        onTap();\n"
    "        if (onHold) {\n"
    "          if (holdTimer) clearInterval(holdTimer);\n"
    "          holdTimer = setInterval(onHold, 130);\n"
    "        }\n"
    "      }, node);\n"
    "      var end = function(e) {\n"
    "        stopEv(e);\n"
    "        if (holdTimer) { clearInterval(holdTimer); holdTimer = null; }\n"
    "      };\n"
    "      node.on(ET.TOUCH_END, end, node);\n"
    "      node.on(ET.TOUCH_CANCEL, end, node);\n"
    "    } catch (err) {}\n"
    "  }\n"
    "  function makeBox(cc, parent, w, h, x, y, r, g, b, a) {\n"
    "    var n = mkNode(cc, 'bb_box');\n"
    "    setAnchor(cc, n, 0.5, 0.5);\n"
    "    setSize(cc, n, w, h);\n"
    "    setXY(cc, n, x, y);\n"
    "    setLayer(cc, n);\n"
    "    var gr = null;\n"
    "    try { if (cc.Graphics) gr = n.addComponent(cc.Graphics); } catch (e) {}\n"
    "    if (gr) {\n"
    "      try {\n"
    "        gr.rect(-w / 2, -h / 2, w, h);\n"
    "        gr.fillColor = new cc.Color(r, g, b, a == null ? 255 : a);\n"
    "        gr.fill();\n"
    "      } catch (e) {}\n"
    "    }\n"
    "    if (parent && parent.addChild) parent.addChild(n);\n"
    "    return n;\n"
    "  }\n"
    "  function makeText(cc, parent, s, size, x, y, w, h, color) {\n"
    "    var n = mkNode(cc, 'bb_txt');\n"
    "    setAnchor(cc, n, 0.5, 0.5);\n"
    "    setSize(cc, n, w, h);\n"
    "    setXY(cc, n, x, y);\n"
    "    setLayer(cc, n);\n"
    "    var l = null;\n"
    "    try { if (cc.Label) l = n.addComponent(cc.Label); } catch (e) {}\n"
    "    if (l) {\n"
    "      try { l.string = s; } catch (e) {}\n"
    "      try { l.fontSize = size; l.lineHeight = size + 2; } catch (e) {}\n"
    "      try {\n"
    "        var HA = null;\n"
    "        if (cc.Label && cc.Label.HorizontalAlign) HA = cc.Label.HorizontalAlign;\n"
    "        else if (cc.HorizontalTextAlignment) HA = cc.HorizontalTextAlignment;\n"
    "        if (HA) {\n"
    "          l.horizontalAlign = HA.CENTER;\n"
    "          try { l.verticalAlign = HA.CENTER; } catch (e) {}\n"
    "        }\n"
    "      } catch (e) {}\n"
    "      try { l.color = color || new cc.Color(255, 255, 255, 255); } catch (e) {}\n"
    "    }\n"
    "    if (parent && parent.addChild) parent.addChild(n);\n"
    "    return { node: n, label: l };\n"
    "  }\n"
    "  function layout(cc) {\n"
    "    if (!panel || !panel.isValid) return;\n"
    "    try {\n"
    "      var vs = visSize(cc);\n"
    "      var pp = getXY(cc, panel);\n"
    "      var W = collapsed ? 60 : 236, H = 46;\n"
    "      setSize(cc, panel, W, H);\n"
    "      var nx = Math.max(70, Math.min((vs.width || 960) - 70, pp.x));\n"
    "      var ny = Math.max(50, Math.min((vs.height || 640) - 50, pp.y));\n"
    "      setXY(cc, panel, nx, ny);\n"
    "      var kids = (panel.children || []).slice();\n"
    "      try { if (panel.removeAllChildren) panel.removeAllChildren(); } catch (e) {}\n"
    "      for (var i = 0; i < kids.length; i++) { try { kids[i].destroy(); } catch (e) {} }\n"
    "\n"
    "      makeBox(cc, panel, W, H, 0, 0, 12, 18, 24, 225);\n"
    "      lblComp = null;\n"
    "      if (collapsed) {\n"
    "        var openBtn = makeBox(cc, panel, 50, 38, 0, 0, 28, 150, 40, 255);\n"
    "        makeText(cc, openBtn, 'SPD', 15, 0, 0, 50, 38, new cc.Color(255, 255, 255, 255));\n"
    "        bindBtn(cc, openBtn, function(){ collapsed = false; layout(cc); });\n"
    "      } else {\n"
    "        var minus = makeBox(cc, panel, 40, 36, -92, 0, 44, 52, 62, 255);\n"
    "        makeText(cc, minus, '-', 24, 0, 0, 40, 36, new cc.Color(255, 255, 255, 255));\n"
    "        bindBtn(cc, minus, function(){ setSpeed(SP - 0.25); }, function(){ setSpeed(SP - 0.25); });\n"
    "\n"
    "        var t = makeText(cc, panel, fmtSpeed(SP), 18, -22, 0, 104, 36, new cc.Color(120, 255, 160, 255));\n"
    "        lblComp = t.label;\n"
    "\n"
    "        var plus = makeBox(cc, panel, 40, 36, 46, 0, 44, 52, 62, 255);\n"
    "        makeText(cc, plus, '+', 24, 0, 0, 40, 36, new cc.Color(255, 255, 255, 255));\n"
    "        bindBtn(cc, plus, function(){ setSpeed(SP + 0.25); }, function(){ setSpeed(SP + 0.25); });\n"
    "\n"
    "        var fold = makeBox(cc, panel, 40, 36, 91, 0, 60, 60, 70, 255);\n"
    "        makeText(cc, fold, 'v', 20, 0, 0, 40, 36, new cc.Color(255, 255, 255, 255));\n"
    "        bindBtn(cc, fold, function(){ collapsed = true; layout(cc); });\n"
    "      }\n"
    "      setLayerTree(cc, panel);\n"
    "    } catch (e) { dbg.err = 'layout:' + (e && e.message); }\n"
    "  }\n"
    "  function buildPanel(cc) {\n"
    "    if (panel && panel.isValid) return;\n"
    "    panel = null; lblComp = null;\n"
    "    var scene = curScene(cc);\n"
    "    if (!scene) return;\n"
    "    var parent = findCanvas(cc, scene) || scene;\n"
    "    try {\n"
    "      var vs = visSize(cc);\n"
    "      panel = mkNode(cc, 'BB_SpeedPanel');\n"
    "      setAnchor(cc, panel, 0.5, 0.5);\n"
    "      setLayer(cc, panel);\n"
    "      if (parent.addChild) parent.addChild(panel);\n"
    "      try { if (panel.setSiblingIndex && parent.children) panel.setSiblingIndex(parent.children.length - 1); } catch (e) {}\n"
    "      setXY(cc, panel, (vs.width || 960) - 150, (vs.height || 640) - 56);\n"
    "      setSize(cc, panel, 236, 46);\n"
    "      var dragging = false, lastX = 0, lastY = 0;\n"
    "      var ET = cc.Node.EventType;\n"
    "      try {\n"
    "        panel.on(ET.TOUCH_START, function(e) {\n"
    "          stopEv(e);\n"
    "          dragging = true;\n"
    "          var loc = evLoc(e);\n"
    "          lastX = loc.x; lastY = loc.y;\n"
    "        }, panel);\n"
    "        panel.on(ET.TOUCH_MOVE, function(e) {\n"
    "          if (!dragging) return;\n"
    "          stopEv(e);\n"
    "          var loc = evLoc(e);\n"
    "          var p = getXY(cc, panel);\n"
    "          setXY(cc, panel, p.x + (loc.x - lastX), p.y + (loc.y - lastY));\n"
    "          lastX = loc.x; lastY = loc.y;\n"
    "        }, panel);\n"
    "        panel.on(ET.TOUCH_END, function(e){ stopEv(e); dragging = false; }, panel);\n"
    "        panel.on(ET.TOUCH_CANCEL, function(e){ stopEv(e); dragging = false; }, panel);\n"
    "      } catch (e) {}\n"
    "      panelScene = scene;\n"
    "      layout(cc);\n"
    "      dbg.panel = 1;\n"
    "    } catch (e) {\n"
    "      dbg.err = 'build:' + (e && e.message);\n"
    "      try { if (panel) panel.destroy(); } catch (x) {}\n"
    "      panel = null;\n"
    "    }\n"
    "  }\n"
    "  function tryInit() {\n"
    "    try {\n"
    "      if (!CC) CC = getCC();\n"
    "      if (!CC) return;\n"
    "      dbg.cc = 1;\n"
    "      dbg.v3 = isV3(CC) ? 1 : 0;\n"
    "      var sc = curScene(CC);\n"
    "      if (!sc) return;\n"
    "      if (panel && panel.isValid) {\n"
    "        if (panelScene === sc) return;\n"
    "        try { panel.destroy(); } catch (e) {}\n"
    "        panel = null; lblComp = null;\n"
    "      }\n"
    "      buildPanel(CC);\n"
    "    } catch (e) { dbg.err = 'try:' + (e && e.message); }\n"
    "  }\n"
    "  tryInit();\n"
    "  if (G.setInterval) initTimer = G.setInterval(tryInit, 500);\n"
    "})();\n"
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

// v44 确定性加速：等长原地扫描 game.js 中所有 "speed:<数字>"，把数值乘 2 且保持字节长度不变。
// 只处理乘 2 后位数不变的数字（3 位如 125->250、150->300、100->200、200->400；
// 2 位且 <50 如 30->60、20->40、40->80），单次线性扫描，绝不二次翻倍，不改变 game.js 总长度。
// 这条路径不走任何时钟，直接作用于游戏配置，与 P1/P2 同样是已证实 100% 命中的 dec 原地改写。
// v46 全维度等长加速：只缩放 game.js 业务配置里的数值，严格保持每个数字的字节长度，
// 因此 game.js 总长度不变、不触发任何长度/哈希校验，也不注入任何代码、不碰原生时钟。
// 单次进程内只执行一次（gBBBoostDone），绝不会二次翻倍。
static int gBBBoostDone = 0;
// v52: 0=未运行 1=补丁命中 2=用户关闭 3=主块未命中 4=本进程已应用
static int gBBBoostStatus = 0;
static int gBBBoostHits = 0;
static UIWindow *gBBPanelWin = nil;  // v52: 前置到此处，供 BBBoostAll 刷新面板标记

// v47 唯一真正的关卡主循环倍率开关（game.js 中唯一命中，117B 严格等长）：
// 原：he.j5o20z8a=function(){var e=!0;(I.getTreeAllObjects().length>0||g.jubkchpg().length>0)&&(e=!1),this.timeScale=e?D:1}
//     D = e("SQTimeScale",4) 常量；场上有树/特殊物体时 timeScale 直接掉回 1，关卡时间轴 lifeTime 不加速。
// 改：he.j5o20z8a=function(){this.timeScale=12} + 空格补齐到 117B
//     主循环 he.m2m9pd2u 每帧调用 A.nex17ss7(e*this.timeScale) 与 u.e9fju277(e*this.timeScale)，
//     直接驱动 lifeTime（出怪波次 hdb7fpc6、移动门 ca23ehl7、场景事件 py0dvrix、倒计时 ws8viroc）。
// v50 全局变速（2x/3x/4x 档位，主循环 + 19 处 Cocos Component.update 同步）：
// (A) 主循环 he.m2m9pd2u 入参 e 即每帧 dt，入口插 e*=N;，
//     15 个下游子系统与两条 lifeTime 累加统一 N 倍；
//     he.j5o20z8a 压成 timeScale=1（去掉「有树就掉回 1 倍」降速分支）。
//     此块 951B -> 937B（-14B），且必须用 memmove 把后续数据左移 14B，
//     否则原地 memcpy 会在块尾残留 14B 原字符导致 game.js 语法损坏（v49 的根因）。
// (B) 武器攻击/子弹/怪物走独立 Cocos Component.update(dt) 链，dt 被
//     e=Math.min(e,.02/.033/.05) 钳制且不受 (A) 影响。19 处统一改为
//     e=Math.min(e*N,.2)，合计 +14B，与 (A) 精确抵消，总长严格不变。
//     档位 N 为 1 位数字（2/3/4），替换只改单字节，长度恒定。
static const char *kBBMainScaleFrom =
    "he.m2m9pd2u=function(e){this.j5o20z8a(),I.clear(),L.update(e);var t=A.mc4hwq34()"
    ";this.um5pk2ab(t);var i=Math.floor(t/5);A.nex17ss7(e*this.timeScale),g.m59skra4("
    "e),w.nhbxtnon(e),O.mbdhswim(e),b.ok5gdlpr(e),S.bi7umtqk(e),T.d8ha599g(e),k.bneeu"
    "hos(e),R.jqhwooyq(e),M.ahgpf1xc(e),j.py0dvrix(e),this.curState!=E.ShowSpecialAni"
    "m&&(v.s4sc4amz(e),m.kftpyjbo(e),W.phgtpp6j(e),V.suolah40(e),u.e9fju277(e*this.ti"
    "meScale),this.useRvo&&Rvo.Simulator.instance.doStep(e),g.k508hlrw(e),Math.floor("
    "A.mc4hwq34()/5)!=i&&this.of1ibp5r())},he.al5rlrxe=function(){if(this.useRvo){Rvo"
    ".Simulator.instance.clear(),Rvo.Simulator.instance.addObstacle([new Rvo.Vector2("
    "-2e3,-495),new Rvo.Vector2(2e3,-495),new Rvo.Vector2(2e3,-800),new Rvo.Vector2(-"
    "2e3,-800)]),Rvo.Simulator.instance.processObstacles();Rvo.Simulator.instance.set"
    "AgentDefaults(4,5,.1,.1,200,20)}},he.j5o20z8a=function(){var e=!0;(I.getTreeAllO"
    "bjects().length>0||g.jubkchpg().length>0)&&(e=!1),this.timeScale=e?D:1}";
static const char *kBBMainScaleTo =
    "he.m2m9pd2u=function(e){e*=3;this.j5o20z8a(),I.clear(),L.update(e);var t=A.mc4hw"
    "q34();this.um5pk2ab(t);var i=Math.floor(t/5);A.nex17ss7(e*this.timeScale),g.m59s"
    "kra4(e),w.nhbxtnon(e),O.mbdhswim(e),b.ok5gdlpr(e),S.bi7umtqk(e),T.d8ha599g(e),k."
    "bneeuhos(e),R.jqhwooyq(e),M.ahgpf1xc(e),j.py0dvrix(e),this.curState!=E.ShowSpeci"
    "alAnim&&(v.s4sc4amz(e),m.kftpyjbo(e),W.phgtpp6j(e),V.suolah40(e),u.e9fju277(e*th"
    "is.timeScale),this.useRvo&&Rvo.Simulator.instance.doStep(e),g.k508hlrw(e),Math.f"
    "loor(A.mc4hwq34()/5)!=i&&this.of1ibp5r())},he.al5rlrxe=function(){if(this.useRvo"
    "){Rvo.Simulator.instance.clear(),Rvo.Simulator.instance.addObstacle([new Rvo.Vec"
    "tor2(-2e3,-495),new Rvo.Vector2(2e3,-495),new Rvo.Vector2(2e3,-800),new Rvo.Vect"
    "or2(-2e3,-800)]),Rvo.Simulator.instance.processObstacles();Rvo.Simulator.instanc"
    "e.setAgentDefaults(4,5,.1,.1,200,20)}},he.j5o20z8a=function(){this.timeScale=1} "
    "                                                         ";

// 先收集全部命中偏移，再从后往前逐处替换：
// end 为当前有效数据上界（主块左移后为 n-14），每处替换后 end += tl-fl，
// 19 处累计 +14B 恰好扩展到 n，memmove 目标终点永远 <= n，绝不越界、绝不重复命中。
static int BBReplaceAllInPlace(uint8_t *buf, NSUInteger *endPtr, const char *from, const char *to) {
    size_t fl = strlen(from), tl = strlen(to);
    NSUInteger end = *endPtr;
    NSUInteger offs[64];
    int cnt = 0;
    NSUInteger pos = 0;
    while (pos + fl <= end && cnt < 64) {
        uint8_t *p = (uint8_t *)BBMemmem(buf + pos, end - pos, from, fl);
        if (!p) break;
        offs[cnt++] = (NSUInteger)(p - buf);
        pos = (NSUInteger)(p - buf) + fl;
    }
    for (int i = cnt - 1; i >= 0; i--) {
        uint8_t *p = buf + offs[i];
        if (tl != fl) memmove(p + tl, p + fl, end - offs[i] - fl);
        memcpy(p, to, tl);
        if (tl > fl) end += tl - fl;
    }
    *endPtr = end;
    return cnt;
}

static int BBBoostLevel(void) {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    NSInteger v = [ud objectForKey:@"BBBoostLevel"] ? [ud integerForKey:@"BBBoostLevel"] : 3;
    if (v < 2) v = 2;
    if (v > 4) v = 4;
    return (int)v;
}

static int BBBoostAll(uint8_t *buf, NSUInteger n) {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    if ([ud objectForKey:@"BBBoostOn"] && ![ud boolForKey:@"BBBoostOn"]) {
        gBBBoostStatus = 2;
        BBLog(@"[boost] disabled by user (1x, original game.js kept)");
        return 0;
    }
    if (__atomic_exchange_n(&gBBBoostDone, 1, __ATOMIC_ACQ_REL)) {
        gBBBoostStatus = 4;
        BBLog(@"[boost] already applied this process");
        return 0;
    }
    int lvl = BBBoostLevel();
    size_t fl = strlen(kBBMainScaleFrom), tl = strlen(kBBMainScaleTo);
    int mainHit = 0;
    // v51: 新块比原块短 14B，必须先 memmove 把 p+fl 之后的数据左移 14B 到 p+tl，
    // 再由后面 19 处 dtCaps 替换（净 +14B）精确补回，总长严格守恒。
    if (fl > tl && (fl - tl) == 14 && fl <= n) {
        uint8_t *p = (uint8_t *)BBMemmem(buf, n, kBBMainScaleFrom, fl);
        if (p) {
            NSUInteger off = (NSUInteger)(p - buf);
            memmove(p + tl, p + fl, n - off - fl);
            memcpy(p, kBBMainScaleTo, tl);
            uint8_t *ins = (uint8_t *)BBMemmem(p, 60, "e*=3;", 5);
            if (ins) ins[3] = (uint8_t)('0' + lvl);
            mainHit = 1;
        }
    }
    if (!mainHit) {
        gBBBoostStatus = 3;
        BBLog(@"[boost] ERROR main block not found (fl=%zu tl=%zu n=%lu) - abort dtCaps",
              fl, tl, (unsigned long)n);
        return 0;
    }
    char cap[32];
    snprintf(cap, sizeof(cap), "e=Math.min(e*%d,.2)", lvl);
    // (B) 主块已左移 14B，有效上界 n-14；19 处 dtCaps 从后往前累计右移 14B，恰好回到 n
    NSUInteger valid = n - (NSUInteger)(fl - tl);
    int c1 = BBReplaceAllInPlace(buf, &valid, "e=Math.min(e,.02)",  cap);
    int c2 = BBReplaceAllInPlace(buf, &valid, "e=Math.min(e,.033)", cap);
    int c3 = BBReplaceAllInPlace(buf, &valid, "e=Math.min(e,.05)",  cap);
    gBBBoostHits = mainHit + c1 + c2 + c3;
    gBBBoostStatus = 1;
    BBLog(@"[boost] global x%d main=%d dtCaps=%d/%d/%d total=%d",
          lvl, mainHit, c1, c2, c3, gBBBoostHits);
    // 同步刷新悬浮窗命中标记，无需导出日志即可看到 ✓ / ✗
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        id vc = gBBPanelWin.rootViewController;
        if ([vc respondsToSelector:@selector(refreshLabel)]) [vc performSelector:@selector(refreshLabel)];
    });
    return gBBBoostHits;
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
    if (changed) { BBBoostAll(p, n); return 1; }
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

// v32: 宿主小游戏运行时是 primjs(QuickJS)/Lynx，不走 JavaScriptCore，JSC interpose 永远命中不了
// （v30 真机日志 jscHits=0 已证实）。这里全部停用，改为下方 v32 原生时间函数 interpose + 原生悬浮窗。
// BB_INTERPOSE(BBJSC_UTF8, JSStringCreateWithUTF8CString)
// BB_INTERPOSE(BBJSC_Chars, JSStringCreateWithCharacters)
// BB_INTERPOSE(BBJSC_Eval, JSEvaluateScript)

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

// ================= v41: 游戏 JS 层虚拟时钟（只加速游戏，不加速汽水音乐本体） =================
// v40 真机验证：GOT 重绑后缩放的是主二进制（汽水音乐本体）的 gettimeofday，
// 游戏引擎的时间并不经过主二进制 GOT 槽，所以本体变速而游戏不变速。
// 宿主小游戏实际跑在 BDPQJContext（QuickJS/primjs），其 -evaluateScript: 入口
// 已被本 dylib hook。v41 直接在该入口对游戏大脚本前置拼接一段 JS 虚拟时钟，
// 接管游戏 JS 世界的 Date.now / performance.now / requestAnimationFrame，
// 原生悬浮窗通过 gBBGameQJCtx 调用 __bbSetSpeed 实时改倍率。
static NSString * const gBBJSSpeedBoot = @";(function(){var G=(typeof globalThis!=='undefined')?globalThis:(typeof window!=='undefined'?window:this);if(G.__bbSpeedBoot)return;G.__bbSpeedBoot=1;var SP=1;try{var v=parseFloat(G.localStorage&&G.localStorage.getItem('bb_speed'));if(v>=0.25&&v<=8)SP=v;}catch(e){}var rDate=Date.now.bind(Date);var rPerf=(typeof performance!=='undefined'&&performance.now)?performance.now.bind(performance):null;var rDLast=rDate(),vDate=rDLast;var rP0=rPerf?rPerf():0,rPLast=rP0,vPerf=rP0;var lastPoll=rDLast;function poll(){var r=rDate();if(r-lastPoll>=250){lastPoll=r;try{var v=parseFloat(G.localStorage&&G.localStorage.getItem('bb_speed'));if(v>=0.25&&v<=8&&v!==SP){SP=v;G.__bbSpeed=SP;}}catch(e){}}}function tick(){poll();var r=rDate(),dt=r-rDLast;if(dt<0)dt=0;if(dt>500)dt=500;rDLast=r;vDate+=dt*SP;if(rPerf){var p=rPerf(),dp=p-rPLast;if(dp<0)dp=0;if(dp>500)dp=500;rPLast=p;vPerf+=dp*SP;}}try{Date.now=function(){tick();return Math.floor(vDate);};}catch(e){}if(rPerf){try{performance.now=function(){tick();return vPerf;};}catch(e){}}var raf=G.requestAnimationFrame?G.requestAnimationFrame.bind(G):null;if(raf){G.requestAnimationFrame=function(cb){return raf(function(){tick();return cb(vPerf);});};}var rST=G.setTimeout?G.setTimeout.bind(G):null;var rSI=G.setInterval?G.setInterval.bind(G):null;if(rST){G.setTimeout=function(fn,d){return rST(fn,SP===1?d:Math.max(1,Math.round((Number(d)||0)/SP)));};}if(rSI){G.setInterval=function(fn,d){return rSI(fn,SP===1?d:Math.max(1,Math.round((Number(d)||0)/SP)));};}G.__bbSetSpeed=function(s){s=Number(s);if(!isFinite(s))s=1;s=Math.round(Math.max(0.25,Math.min(8,s))*4)/4;SP=s;G.__bbSpeed=s;try{G.localStorage&&G.localStorage.setItem('bb_speed',String(s));}catch(e){}return s;};G.__bbGetSpeed=function(){return SP;};G.__bbSpeed=SP;})();";
static __weak id gBBGameQJCtx = nil;
static __weak id gBBGameJSCtx = nil;
static int gBBJSBootHits = 0;

// v43 关键：真机 banbypass(2).log 证实 BDPQJContext/C 等 evaluateScript 入口全部未命中
// （jsBoot=0），唯一 100% 命中的游戏明文入口是 BDPPkgFileDecrypter / BDPODRXLoader
// 返回的 8,943,568 字节 game.js 数据（[patch] dec NSMutableData 原地改写成功 len=8943568）。
// v46: 下面两个 bootstrap 函数已停用（纯等长数值改写，保证 game.js 长度严格不变）
static id BBAppendSpeedBoot(id r, const char *tag) { (void)tag; return r; }  // v46: 禁用尾部注入，保证长度严格不变

static id BBPrependSpeedBoot(id script) { return script; }  // v46: 禁用前置注入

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
        r = BBAppendSpeedBoot(r, "L.gd");
    } @catch (NSException *e) { }
    return r;
}

// 3) 脚本执行入口兜底（只对超大参数做检查；每个方法纯透传语义不变）
static id (*gO_rtEval)(id, SEL, id, id) = NULL;
static id BBH_rtEval(id self, SEL _cmd, id script, id completion) {
    id s2 = script;
    @try { s2 = BBPrependSpeedBoot(script); s2 = BBTryPatchArg(@"rt.eval", s2); } @catch (NSException *e) { s2 = script; }
    return gO_rtEval ? gO_rtEval(self, _cmd, s2, completion) : nil;
}
static void (*gO_rtLoad)(id, SEL, id, id, id) = NULL;
static void BBH_rtLoad(id self, SEL _cmd, id script, id fileSource, id completion) {
    id s2 = script;
    @try { s2 = BBPrependSpeedBoot(script); s2 = BBTryPatchArg(@"rt.load", s2); } @catch (NSException *e) { s2 = script; }
    if (gO_rtLoad) gO_rtLoad(self, _cmd, s2, fileSource, completion);
}
static void (*gO_rtTryLoad)(id, SEL, id, id, id) = NULL;
static void BBH_rtTryLoad(id self, SEL _cmd, id script, id fileSource, id completion) {
    id s2 = script;
    @try { s2 = BBPrependSpeedBoot(script); s2 = BBTryPatchArg(@"rt.tryLoad", s2); } @catch (NSException *e) { s2 = script; }
    if (gO_rtTryLoad) gO_rtTryLoad(self, _cmd, s2, fileSource, completion);
}

// BDPJCContext / BDPQJContext: evaluateScript:withSourceURL: 与 evaluateScript:
static id (*gO_jcEval)(id, SEL, id, id) = NULL;
static id BBH_jcEval(id self, SEL _cmd, id script, id url) {
    id s2 = script;
    @try { s2 = BBPrependSpeedBoot(script); if (s2 != script) gBBGameJSCtx = self; s2 = BBTryPatchArg(@"jc.eval", s2); } @catch (NSException *e) { s2 = script; }
    return gO_jcEval ? gO_jcEval(self, _cmd, s2, url) : nil;
}
static id (*gO_jcEval1)(id, SEL, id) = NULL;
static id BBH_jcEval1(id self, SEL _cmd, id script) {
    id s2 = script;
    @try { s2 = BBPrependSpeedBoot(script); if (s2 != script) gBBGameJSCtx = self; s2 = BBTryPatchArg(@"jc.eval1", s2); } @catch (NSException *e) { s2 = script; }
    return gO_jcEval1 ? gO_jcEval1(self, _cmd, s2) : nil;
}
static id (*gO_qjEval)(id, SEL, id, id) = NULL;
static id BBH_qjEval(id self, SEL _cmd, id script, id url) {
    id s2 = script;
    @try {
        s2 = BBPrependSpeedBoot(s2);
        if (s2 != script) gBBGameQJCtx = self;
        s2 = BBTryPatchArg(@"qj.eval", s2);
    } @catch (NSException *e) { s2 = script; }
    return gO_qjEval ? gO_qjEval(self, _cmd, s2, url) : nil;
}
static id (*gO_qjEval1)(id, SEL, id) = NULL;
static id BBH_qjEval1(id self, SEL _cmd, id script) {
    id s2 = script;
    @try {
        s2 = BBPrependSpeedBoot(s2);
        if (s2 != script) gBBGameQJCtx = self;
        s2 = BBTryPatchArg(@"qj.eval1", s2);
    } @catch (NSException *e) { s2 = script; }
    return gO_qjEval1 ? gO_qjEval1(self, _cmd, s2) : nil;
}

static void BBPushOneJSCtx(id ctx, NSString *cmd, double s, const char *tag) {
    if (!ctx) return;
    @try {
        // 直接调原实现，避免再经过 evaluateScript: hook；短脚本不会触发 bootstrap 注入
        if (gO_qjEval1) (void)gO_qjEval1(ctx, @selector(evaluateScript:), cmd);
        else if (gO_qjEval) (void)gO_qjEval(ctx, @selector(evaluateScript:withSourceURL:), cmd, nil);
        else if (gO_jcEval1) (void)gO_jcEval1(ctx, @selector(evaluateScript:), cmd);
        else if (gO_jcEval) (void)gO_jcEval(ctx, @selector(evaluateScript:withSourceURL:), cmd, nil);
        BBLog(@"[speed] js push %.2fx %s ctx=%p", s, tag, ctx);
    } @catch (NSException *e) { }
}
static void BBPushJSSpeed(double s) {
    // 同步写入 NSUserDefaults，供 JS 侧 localStorage 轮询兜底（若宿主 localStorage 由 NSUserDefaults 实现）
    @try {
        NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
        [ud setObject:[NSString stringWithFormat:@"%.2f", s] forKey:@"bb_speed"];
        [ud synchronize];
    } @catch (NSException *e) { }
    NSString *cmd = [NSString stringWithFormat:@"(function(){if(globalThis.__bbSetSpeed)globalThis.__bbSetSpeed(%.4f);})();", s];
    BBPushOneJSCtx(gBBGameQJCtx, cmd, s, "qj");
    BBPushOneJSCtx(gBBGameJSCtx, cmd, s, "jc");
}

// BDPWKGamePage / BDPWebViewPage / BDPAnnieViewPage evaluateScript:completion:
static void (*gO_wkEval)(id, SEL, id, id) = NULL;
static void BBH_wkEval(id self, SEL _cmd, id script, id completion) {
    id s2 = script;
    @try { s2 = BBPrependSpeedBoot(script); s2 = BBTryPatchArg(@"wk.eval", s2); } @catch (NSException *e) { s2 = script; }
    if (gO_wkEval) gO_wkEval(self, _cmd, s2, completion);
}
static void (*gO_wvEval)(id, SEL, id, id) = NULL;
static void BBH_wvEval(id self, SEL _cmd, id script, id completion) {
    id s2 = script;
    @try { s2 = BBPrependSpeedBoot(script); s2 = BBTryPatchArg(@"wv.eval", s2); } @catch (NSException *e) { s2 = script; }
    if (gO_wvEval) gO_wvEval(self, _cmd, s2, completion);
}
static void (*gO_anEval)(id, SEL, id, id) = NULL;
static void BBH_anEval(id self, SEL _cmd, id script, id completion) {
    id s2 = script;
    @try { s2 = BBPrependSpeedBoot(script); s2 = BBTryPatchArg(@"an.eval", s2); } @catch (NSException *e) { s2 = script; }
    if (gO_anEval) gO_anEval(self, _cmd, s2, completion);
}

// BusinessEngine evaluateScript:pageID:dest:completion:
#define BB_ENGINE(NAME, TAG) \
static void (*gO_##NAME##_eval)(id, SEL, id, long long, unsigned long long, id) = NULL; \
static void BBH_##NAME##_eval(id self, SEL _cmd, id script, long long pageID, unsigned long long dest, id completion) { \
    id s2 = script; \
    @try { s2 = BBPrependSpeedBoot(script); s2 = BBTryPatchArg(@TAG, s2); } @catch (NSException *e) { s2 = script; } \
    if (gO_##NAME##_eval) gO_##NAME##_eval(self, _cmd, s2, pageID, dest, completion); \
}

BB_ENGINE(BDPNativeGameBusinessEngine, "engN")
BB_ENGINE(BDPWKGameBusinessEngine, "engW")
BB_ENGINE(BDPStarkBusinessEngine, "engS")
BB_ENGINE(BDPInteractGameBusinessEngine, "engI")
BB_ENGINE(BDPAnnieAppBusinessEngine, "engA")

// v32 前置声明（定义在下方原生变速/悬浮窗段）
static void (*gO_bbAppear)(id, SEL, BOOL);
static void (*gO_bbDisappear)(id, SEL, BOOL);
static void BBH_VCAppear(id self, SEL _cmd, BOOL anim);
static void BBH_VCDisappear(id self, SEL _cmd, BOOL anim);
static void BBInitSpeed(void);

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
        // v32: 小游戏页面出现/消失时自动显示/隐藏原生变速悬浮窗
        BBHookOne("UIViewController", "viewDidAppear:", (IMP)BBH_VCAppear, (void **)&gO_bbAppear);
        BBHookOne("UIViewController", "viewDidDisappear:", (IMP)BBH_VCDisappear, (void **)&gO_bbDisappear);
    }
}

// ================= v32: 原生变速（时间函数 interpose）+ 原生悬浮窗 =================
// 宿主小游戏运行时是 primjs(QuickJS)/Lynx（宿主二进制里是 primjs3jsc 符号，不是系统 JavaScriptCore），
// 所以 v30/v31 在 JSC 层的注入永远命中不了（v30 日志 jscHits=0 已证实）。
// v32 改成进程级时间函数拦截 + UIKit 原生悬浮窗：
//   1) dyld __DATA,__interpose 接管 gettimeofday / clock_gettime / clock_gettime_nsec_np /
//      mach_absolute_time / mach_continuous_time，按倍率拉伸时间；换倍率时重设基准，时间连续不跳变；
//   2) 原生 UIKit 悬浮窗（右上角 SPD -/+ 折叠 可拖动，0.25x~8x，点数字复位 1x），
//      倍率存 NSUserDefaults("BBSpeed")，下次进游戏自动恢复；
//   3) 进入小游戏页面（BDPNativeGame*/BDPWKGame*/BDPGame*）自动显示，退出自动隐藏。

typedef struct {
    double sp;
    int64_t wr;   // wall real base (us since epoch)
    int64_t wv;   // wall virtual base (us)
    int64_t mr;   // mono real base (ns)
    int64_t mv;   // mono virtual base (ns)
} BBSpeedSnap;

static uint64_t gBBSpeedBits = 0x3FF0000000000000ULL; // double 1.0
static int64_t gBBWallR = 0, gBBWallV = 0, gBBMonoR = 0, gBBMonoV = 0;
static uint32_t gBBSpeedSeq = 0;
static pthread_mutex_t gBBSetLock = PTHREAD_MUTEX_INITIALIZER;
static int (*gBBRealGtod)(struct timeval *, void *) = NULL;
static int (*gBBRealCg)(clockid_t, struct timespec *) = NULL;
static uint64_t (*gBBRealNsecNp)(clockid_t) = NULL;
static uint64_t (*gBBRealMachAbs)(void) = NULL;
static uint64_t (*gBBRealMachCont)(void) = NULL;
static double (*gBBRealCFAbs)(void) = NULL;
static mach_timebase_info_data_t gBBTimebase;
static uint64_t gBBCntGtod = 0, gBBCntCg = 0, gBBCntNsec = 0, gBBCntMach = 0, gBBCntScaled = 0, gBBCntMain = 0, gBBCntGot = 0;
static int gBBTimeInited = 0;
static int gBBTimeSafe = 0;          // v38: GOT 重绑抓到真实时间函数指针后才置 1
static int gBBTimeEnabled = 0;       // 只有用户在悬浮窗点 +/- 后才会缩放时间（启动永远 1.0 安全态）
static int64_t gBBMonoVMax = 0;      // 虚拟单调时间只增不减，避免系统定时器/看门狗异常
static __thread int gBBInTimeLoad = 0;

// 仅当调用来自主可执行文件的 __TEXT,__text（游戏引擎/primjs 内嵌于此）才缩放时间，
// libsystem / Foundation / UIKit / 广告 SDK 等系统时间调用全部原样透传。
static int BBInMainText(void *retAddr) {
    static uintptr_t lo = 0, hi = 0, done = 0;
    if (!done) {
        done = 1;
        const struct mach_header *mh = _dyld_get_image_header(0);
        if (mh && mh->magic == MH_MAGIC_64) {
            unsigned long sz = 0;
            const uint8_t *sec = getsectiondata((const struct mach_header_64 *)mh, "__TEXT", "__text", &sz);
            if (sec && sz) { lo = (uintptr_t)sec; hi = lo + (uintptr_t)sz; }
        }
    }
    uintptr_t pc = (uintptr_t)retAddr;
    return lo != 0 && pc >= lo && pc < hi;
}
// v34: 去掉调用者白名单。游戏引擎经 CoreFoundation/QuartzCore/primjs 取时间时，
// 返回地址落在系统库中，v33 的 BBInMainText 过滤把它们全部排除了 → 悬浮窗有但变速无效。
// 安全仍由三层保障：显式 libSystem 句柄解析真实函数（无递归）；启动固定 1.0x opt-in；
// 虚拟单调时钟只增不减。BBInMainText 仅保留作诊断计数 main=。
static inline int BBShouldScale(void *retAddr) {
    // v41: 关闭原生时钟缩放 —— v40 证实它只加速汽水音乐本体，不影响游戏 QuickJS。
    // 保留 dlsym 真实指针修复，确保所有 gettimeofday 正常返回真实时间而非 -1。
    return 0;
}

static inline double BBSpeedNow(void) {
    uint64_t b = __atomic_load_n(&gBBSpeedBits, __ATOMIC_RELAXED);
    double d; memcpy(&d, &b, 8); return d;
}
static inline void BBSpeedStoreBits(double d) {
    uint64_t b; memcpy(&b, &d, 8);
    __atomic_store_n(&gBBSpeedBits, b, __ATOMIC_RELEASE);
}

static void BBSnapNow(BBSpeedSnap *o) {
    for (;;) {
        uint32_t s1 = __atomic_load_n(&gBBSpeedSeq, __ATOMIC_ACQUIRE);
        if (s1 & 1u) continue;
        o->sp = BBSpeedNow();
        o->wr = __atomic_load_n(&gBBWallR, __ATOMIC_RELAXED);
        o->wv = __atomic_load_n(&gBBWallV, __ATOMIC_RELAXED);
        o->mr = __atomic_load_n(&gBBMonoR, __ATOMIC_RELAXED);
        o->mv = __atomic_load_n(&gBBMonoV, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&gBBSpeedSeq, __ATOMIC_RELAXED) == s1) return;
    }
}
static inline int64_t BBScaleWallUs(int64_t realUs, const BBSpeedSnap *o) {
    if (o->sp == 1.0) return realUs;
    double d = (double)(realUs - o->wr) * o->sp;
    return o->wv + (int64_t)llround(d);
}
static inline int64_t BBScaleMonoNs(int64_t realNs, const BBSpeedSnap *o) {
    if (o->sp == 1.0) return realNs;
    double d = (double)(realNs - o->mr) * o->sp;
    int64_t vn = o->mv + (int64_t)llround(d);
    int64_t last = __atomic_load_n(&gBBMonoVMax, __ATOMIC_RELAXED);
    if (vn < last) vn = last;
    else __atomic_store_n(&gBBMonoVMax, vn, __ATOMIC_RELAXED);
    return vn;
}

static int BBGtod(struct timeval *tv, void *tz);
static int BBCg(clockid_t clk, struct timespec *ts);
static uint64_t BBNsecNp(clockid_t clk);
static uint64_t BBMachTicks(void);
static uint64_t BBMachCont(void);
static double BBCFAbs(void);

static inline uint64_t BBTicksToNs(uint64_t t) {
    if (gBBTimebase.numer == 0 || gBBTimebase.denom == 0) return t;
    return (uint64_t)(((__uint128_t)t * gBBTimebase.numer) / gBBTimebase.denom);
}
static inline uint64_t BBNsToTicks(uint64_t ns) {
    if (gBBTimebase.numer == 0 || gBBTimebase.denom == 0) return ns;
    return (uint64_t)(((__uint128_t)ns * gBBTimebase.denom) / gBBTimebase.numer);
}

// v39 确定性修复（依据 banbypass_crash.log + banbypass(2).log）：
//   crash log: sig=5 (SIGTRAP) 在 dyld 加载 image / CFNetwork 线程中，栈内为
//   MiniAppAdReward.dylib 的时间替换函数 —— iOS 禁止 App 直接执行 syscall() 指令，
//   v37 用 syscall(SYS_gettimeofday) 自造时钟触发 SIGTRAP 启动闪退。
//   v36 已证明主二进制 12 个 GOT 槽全部命中（slots=12 fail=0）且游戏 10s 内调用
//   gettimeofday 约 18 万次；dyld __interpose 完全没有必要，只会把系统库/CFNetwork
//   的时间调用也接管进来。
//   v39 最终方案：
//     1) 彻底移除 __DATA,__interpose 时间函数接管（dyld/CFNetwork/系统库不再经过我们）；
//     2) 无 interpose 时，dyld 绑定主二进制 GOT 槽里就是 libsystem/CoreFoundation 的真实函数；
//        BBRebindImage 在改写槽之前先读出原指针保存为 gBBReal*，再写入替换函数；
//     3) 真实函数由 dlsym(libSystem.B.dylib) 显式解析 + dladdr 防自指，零 interpose / syscall / CNTVCT_EL0；
//     4) 任一真实指针缺失时与 v36 一致安全降级，绝不闪退。

static void BBLoadTimers(void) {
    if (gBBTimebase.numer && gBBTimebase.denom) return;
    mach_timebase_info(&gBBTimebase);
    if (gBBTimebase.numer == 0 || gBBTimebase.denom == 0) {
        gBBTimebase.numer = 125; gBBTimebase.denom = 3;
    }
}

// v40 根因修复：
//   v36~v39 日志恒为 safe=0 gtod=0x0 ... scaled=0，且 gtod=128571 次全部走 BBGtod
//   但立刻 return -1：dyld chained-fixups 的 bind 槽在 dylib constructor 时刻尚未填入
//   真实地址（读到 0），于是抓不到 gBBRealGtod，GOT 重绑后所有 gettimeofday 调用
//   都失败返回 -1，缩放逻辑从未执行 —— 这就是 8 个版本变速始终无效的真正原因。
//   v39 已彻底移除 __DATA,__interpose，因此 dlsym 不再可能解析回本 dylib。
//   这里直接用 libSystem.B.dylib 的显式句柄解析真实实现，并用 dladdr 校验归属，
//   确保零递归、零 syscall、零 CNTVCT_EL0（v37 SIGTRAP 根因）。
static void *BBResolveReal(const char *name) {
    static void *h = NULL;
    if (!h) {
        h = dlopen("/usr/lib/libSystem.B.dylib", RTLD_NOW | RTLD_LOCAL);
        if (!h) h = dlopen(NULL, RTLD_NOW | RTLD_LOCAL);
    }
    if (!h) return NULL;
    void *sym = dlsym(h, name);
    if (!sym) return NULL;
    Dl_info di; memset(&di, 0, sizeof(di));
    if (dladdr(sym, &di) && di.dli_fname && strstr(di.dli_fname, "MiniAppAdReward")) return NULL;
    return sym;
}
static void BBLoadRealTimers(void) {
    if (!gBBRealGtod)  gBBRealGtod  = (int (*)(struct timeval *, void *))BBResolveReal("gettimeofday");
    if (!gBBRealCg)    gBBRealCg    = (int (*)(clockid_t, struct timespec *))BBResolveReal("clock_gettime");
    if (!gBBRealNsecNp) gBBRealNsecNp = (uint64_t (*)(clockid_t))BBResolveReal("clock_gettime_nsec_np");
    if (!gBBRealMachAbs) gBBRealMachAbs = (uint64_t (*)(void))BBResolveReal("mach_absolute_time");
    if (!gBBRealMachCont) gBBRealMachCont = (uint64_t (*)(void))BBResolveReal("mach_continuous_time");
    if (!gBBRealCFAbs) gBBRealCFAbs = (double (*)(void))BBResolveReal("CFAbsoluteTimeGetCurrent");
    if (gBBRealGtod) gBBTimeSafe = 1;
    BBLog(@"[real] dlsym safe=%d gtod=%p cg=%p nsec=%p mach=%p cont=%p cfabs=%p",
          gBBTimeSafe, gBBRealGtod, gBBRealCg, gBBRealNsecNp,
          gBBRealMachAbs, gBBRealMachCont, gBBRealCFAbs);
}

static int64_t BBRealWallUs(void) {
    if (!gBBRealGtod) return 0;
    struct timeval real; memset(&real, 0, sizeof(real));
    if (gBBRealGtod(&real, NULL) != 0) return 0;
    return (int64_t)real.tv_sec * 1000000LL + (int64_t)real.tv_usec;
}
static int64_t BBRealMonoNs(void) {
    if (gBBRealMachAbs) {
        uint64_t t = gBBRealMachAbs();
        return (int64_t)(((__uint128_t)t * gBBTimebase.numer) / gBBTimebase.denom);
    }
    if (gBBRealNsecNp) return (int64_t)gBBRealNsecNp(6 /* CLOCK_MONOTONIC */);
    return BBRealWallUs() * 1000LL; // 兜底：墙钟近似，保证虚拟单调时钟不冻结
}

static int BBGtod(struct timeval *tv, void *tz) {
    if (!gBBRealGtod) {
        if (gBBInTimeLoad) return -1;
        gBBInTimeLoad = 1; BBLoadTimers(); gBBInTimeLoad = 0;
    }
    if (!gBBRealGtod) return -1;
    struct timeval real; memset(&real, 0, sizeof(real));
    int r = gBBRealGtod(tv ? &real : NULL, tz);
    if (!tv || r != 0) return r;
    __atomic_fetch_add(&gBBCntGtod, 1, __ATOMIC_RELAXED);
    if (!BBShouldScale(__builtin_return_address(0))) { *tv = real; return 0; }
    BBSpeedSnap o; BBSnapNow(&o);
    if (o.sp != 1.0) {
        int64_t ru = (int64_t)real.tv_sec * 1000000LL + (int64_t)real.tv_usec;
        int64_t vu = BBScaleWallUs(ru, &o);
        time_t sec = (time_t)(vu / 1000000LL);
        suseconds_t usec = (suseconds_t)(vu % 1000000LL);
        if (usec < 0) { usec += 1000000; sec -= 1; }
        real.tv_sec = sec; real.tv_usec = usec;
        __atomic_fetch_add(&gBBCntScaled, 1, __ATOMIC_RELAXED);
    }
    *tv = real;
    return 0;
}

static int BBCg(clockid_t clk, struct timespec *ts) {
    if (!gBBRealCg) {
        if (gBBInTimeLoad) return -1;
        gBBInTimeLoad = 1; BBLoadTimers(); gBBInTimeLoad = 0;
    }
    if (!gBBRealCg) return -1;
    if (!ts) return gBBRealCg(clk, ts);
    struct timespec real; memset(&real, 0, sizeof(real));
    int r = gBBRealCg(clk, &real);
    if (r != 0) return r;
    __atomic_fetch_add(&gBBCntCg, 1, __ATOMIC_RELAXED);
    if (!BBShouldScale(__builtin_return_address(0))) { *ts = real; return 0; }
    BBSpeedSnap o; BBSnapNow(&o);
    if (o.sp != 1.0) {
        int c = (int)clk;
        if (c == 0) { // CLOCK_REALTIME
            int64_t ru = (int64_t)real.tv_sec * 1000000LL + (int64_t)(real.tv_nsec / 1000);
            int64_t vu = BBScaleWallUs(ru, &o);
            time_t sec = (time_t)(vu / 1000000LL);
            long nsec = (long)((vu % 1000000LL) * 1000LL);
            if (nsec < 0) { nsec += 1000000000L; sec -= 1; }
            real.tv_sec = sec; real.tv_nsec = nsec;
            __atomic_fetch_add(&gBBCntScaled, 1, __ATOMIC_RELAXED);
        } else if (c == 4 || c == 5 || c == 6 || c == 8 || c == 9) { // MONOTONIC / RAW / UPTIME
            int64_t rn = (int64_t)real.tv_sec * 1000000000LL + (int64_t)real.tv_nsec;
            int64_t vn = BBScaleMonoNs(rn, &o);
            time_t sec = (time_t)(vn / 1000000000LL);
            long nsec = (long)(vn % 1000000000LL);
            if (nsec < 0) { nsec += 1000000000L; sec -= 1; }
            real.tv_sec = sec; real.tv_nsec = nsec;
            __atomic_fetch_add(&gBBCntScaled, 1, __ATOMIC_RELAXED);
        }
    }
    *ts = real;
    return 0;
}

static uint64_t BBNsecNp(clockid_t clk) {
    if (!gBBRealNsecNp) {
        if (gBBInTimeLoad) return 0;
        gBBInTimeLoad = 1; BBLoadTimers(); gBBInTimeLoad = 0;
    }
    if (!gBBRealNsecNp) return 0;
    uint64_t real = gBBRealNsecNp(clk);
    __atomic_fetch_add(&gBBCntNsec, 1, __ATOMIC_RELAXED);
    if (!BBShouldScale(__builtin_return_address(0))) return real;
    BBSpeedSnap o; BBSnapNow(&o);
    if (o.sp == 1.0) return real;
    int c = (int)clk;
    if (c == 0) {
        int64_t ru = (int64_t)(real / 1000ULL);
        int64_t vu = BBScaleWallUs(ru, &o);
        __atomic_fetch_add(&gBBCntScaled, 1, __ATOMIC_RELAXED);
        return vu > 0 ? (uint64_t)vu * 1000ULL : 0;
    }
    if (c == 4 || c == 5 || c == 6 || c == 8 || c == 9) {
        int64_t vn = BBScaleMonoNs((int64_t)real, &o);
        __atomic_fetch_add(&gBBCntScaled, 1, __ATOMIC_RELAXED);
        return vn > 0 ? (uint64_t)vn : 0;
    }
    return real;
}

static uint64_t BBMachTicks(void) {
    if (!gBBRealMachAbs) {
        if (gBBInTimeLoad) return 0;
        gBBInTimeLoad = 1; BBLoadTimers(); gBBInTimeLoad = 0;
    }
    if (!gBBRealMachAbs) return 0;
    uint64_t t = gBBRealMachAbs();
    __atomic_fetch_add(&gBBCntMach, 1, __ATOMIC_RELAXED);
    if (!BBShouldScale(__builtin_return_address(0))) return t;
    BBSpeedSnap o; BBSnapNow(&o);
    if (o.sp == 1.0) return t;
    uint64_t ns = BBTicksToNs(t);
    int64_t vn = BBScaleMonoNs((int64_t)ns, &o);
    __atomic_fetch_add(&gBBCntScaled, 1, __ATOMIC_RELAXED);
    return BBNsToTicks(vn > 0 ? (uint64_t)vn : 0);
}

static uint64_t BBMachCont(void) {
    if (!gBBRealMachCont) {
        if (gBBInTimeLoad) return 0;
        gBBInTimeLoad = 1; BBLoadTimers(); gBBInTimeLoad = 0;
    }
    if (!gBBRealMachCont) return 0;
    uint64_t t = gBBRealMachCont();
    __atomic_fetch_add(&gBBCntMach, 1, __ATOMIC_RELAXED);
    if (!BBShouldScale(__builtin_return_address(0))) return t;
    BBSpeedSnap o; BBSnapNow(&o);
    if (o.sp == 1.0) return t;
    uint64_t ns = BBTicksToNs(t);
    int64_t vn = BBScaleMonoNs((int64_t)ns, &o);
    __atomic_fetch_add(&gBBCntScaled, 1, __ATOMIC_RELAXED);
    return BBNsToTicks(vn > 0 ? (uint64_t)vn : 0);
}

static double BBCFAbs(void) {
    if (!gBBRealCFAbs) BBLoadTimers();
    if (!gBBRealCFAbs) return 0.0;
    double real = gBBRealCFAbs();
    __atomic_fetch_add(&gBBCntGtod, 1, __ATOMIC_RELAXED);
    if (!BBShouldScale(__builtin_return_address(0))) return real;
    BBSpeedSnap o; BBSnapNow(&o);
    if (o.sp == 1.0) return real;
    int64_t vu = BBScaleWallUs((int64_t)llround(real * 1000000.0), &o);
    __atomic_fetch_add(&gBBCntScaled, 1, __ATOMIC_RELAXED);
    return (double)vu / 1000000.0;
}

// 显式声明（避免不同 SDK 头文件缺声明导致隐式函数错误）
extern int gettimeofday(struct timeval *, void *);
extern int clock_gettime(clockid_t, struct timespec *);
extern uint64_t clock_gettime_nsec_np(clockid_t);
extern uint64_t mach_absolute_time(void);
extern uint64_t mach_continuous_time(void);

#define BB_TIME_INTERPOSE(replacement, replacee) \
    __attribute__((used)) static struct { const void *replacement; const void *replacee; } \
    _bb_time_interpose_##replacee __attribute__((section("__DATA,__interpose"))) = { \
        (const void *)(unsigned long)&replacement, (const void *)(unsigned long)&replacee };

// v39: 移除时间函数 __interpose —— 只靠 chained-fixups GOT 重绑，避免 dyld/CFNetwork 系统时间调用经过本 dylib（v37 SIGTRAP 根因）

static double BBClampSpeed(double s) {
    if (!(s >= 0.25 && s <= 8.0)) s = (s < 0.25) ? 0.25 : ((s > 8.0) ? 8.0 : 1.0);
    return round(s * 4.0) / 4.0;
}

static void BBPushJSSpeed(double s);
static void BBSetSpeed(double s) {
    s = BBClampSpeed(s);
    BBLoadTimers();
    pthread_mutex_lock(&gBBSetLock);
    int64_t rw = BBRealWallUs();
    int64_t rm = BBRealMonoNs();
    double oldSp = BBSpeedNow();
    int64_t curW = __atomic_load_n(&gBBWallV, __ATOMIC_RELAXED);
    int64_t baseWR = __atomic_load_n(&gBBWallR, __ATOMIC_RELAXED);
    int64_t curM = __atomic_load_n(&gBBMonoV, __ATOMIC_RELAXED);
    int64_t baseMR = __atomic_load_n(&gBBMonoR, __ATOMIC_RELAXED);
    int64_t nvw = curW + (int64_t)llround((double)(rw - baseWR) * oldSp);
    int64_t nvm = curM + (int64_t)llround((double)(rm - baseMR) * oldSp);
    uint32_t sq = __atomic_load_n(&gBBSpeedSeq, __ATOMIC_RELAXED);
    __atomic_store_n(&gBBSpeedSeq, sq + 1, __ATOMIC_RELEASE);
    __atomic_store_n(&gBBWallR, rw, __ATOMIC_RELAXED);
    __atomic_store_n(&gBBWallV, nvw, __ATOMIC_RELAXED);
    __atomic_store_n(&gBBMonoR, rm, __ATOMIC_RELAXED);
    __atomic_store_n(&gBBMonoV, nvm, __ATOMIC_RELAXED);
    __atomic_store_n(&gBBMonoVMax, nvm, __ATOMIC_RELAXED);
    BBSpeedStoreBits(s);
    gBBTimeEnabled = (s != 1.0) ? 1 : 0;
    __atomic_store_n(&gBBSpeedSeq, sq + 2, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&gBBSetLock);
    BBPushJSSpeed(s);
}

@class BBPanelVC;
static BBPanelVC *gBBPanelVC = nil;

static void BBApplySpeedUI(double s);

@interface BBPanelVC : UIViewController
@property (nonatomic, strong) UILabel *spdLabel;
@property (nonatomic, strong) UIButton *btnMinus;
@property (nonatomic, strong) UIButton *btnPlus;
@property (nonatomic, strong) UIButton *btnFold;
@property (nonatomic, assign) BOOL collapsed;
@property (nonatomic, strong) NSTimer *repeatTimer;
@end

@implementation BBPanelVC

- (UIButton *)bbMKButton:(NSString *)title w:(CGFloat)w bg:(UIColor *)bg {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeCustom];
    b.frame = CGRectMake(0, 0, w, 32);
    b.backgroundColor = bg;
    b.layer.cornerRadius = 7;
    b.titleLabel.font = [UIFont boldSystemFontOfSize:18];
    [b setTitle:title forState:UIControlStateNormal];
    [b setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    return b;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor colorWithRed:16.0/255.0 green:22.0/255.0 blue:32.0/255.0 alpha:0.90];
    self.view.layer.cornerRadius = 12;
    self.view.layer.masksToBounds = YES;
    self.view.layer.borderWidth = 1;
    self.view.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.18].CGColor;

    UIColor *btnBg = [UIColor colorWithRed:0.24 green:0.28 blue:0.36 alpha:1.0];
    self.btnMinus = [self bbMKButton:@"-" w:38 bg:btnBg];
    [self.btnMinus addTarget:self action:@selector(onMinusDown) forControlEvents:UIControlEventTouchDown];
    [self.btnMinus addTarget:self action:@selector(onBtnUp) forControlEvents:UIControlEventTouchUpInside|UIControlEventTouchUpOutside|UIControlEventTouchCancel];
    [self.view addSubview:self.btnMinus];

    self.spdLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.spdLabel.textAlignment = NSTextAlignmentCenter;
    self.spdLabel.textColor = [UIColor colorWithRed:120.0/255.0 green:255.0/255.0 blue:160.0/255.0 alpha:1.0];
    self.spdLabel.font = [UIFont monospacedDigitSystemFontOfSize:16 weight:UIFontWeightSemibold];
    self.spdLabel.userInteractionEnabled = YES;
    [self.spdLabel addGestureRecognizer:[[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(onResetTap)]];
    [self.view addSubview:self.spdLabel];

    self.btnPlus = [self bbMKButton:@"+" w:38 bg:btnBg];
    [self.btnPlus addTarget:self action:@selector(onPlusDown) forControlEvents:UIControlEventTouchDown];
    [self.btnPlus addTarget:self action:@selector(onBtnUp) forControlEvents:UIControlEventTouchUpInside|UIControlEventTouchUpOutside|UIControlEventTouchCancel];
    [self.view addSubview:self.btnPlus];

    self.btnFold = [self bbMKButton:@"⇄" w:36 bg:[UIColor colorWithRed:0.26 green:0.26 blue:0.30 alpha:1.0]];
    [self.btnFold addTarget:self action:@selector(onMoveTap) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:self.btnFold];

    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onPan:)];
    [self.view addGestureRecognizer:pan];

    [self relayout];
}

- (void)refreshLabel {
    BOOL on = ![[NSUserDefaults standardUserDefaults] objectForKey:@"BBBoostOn"] ||
              [[NSUserDefaults standardUserDefaults] boolForKey:@"BBBoostOn"];
    // v52: 直接把补丁命中结果标在面板上，✓=已命中20处 / ✗=被关或未命中，无需导出日志
    NSString *mark = (gBBBoostStatus == 1) ? [NSString stringWithFormat:@"✓%d", gBBBoostHits] :
                     ((gBBBoostStatus == 2 || gBBBoostStatus == 3) ? @"✗" : @"");
    self.spdLabel.text = on ? [NSString stringWithFormat:@"%dX%@", BBBoostLevel(), mark] : @"1X";
}
- (void)showTip:(NSString *)s {
    NSString *old = self.spdLabel.text;
    self.spdLabel.text = s;
    __weak BBPanelVC *w = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        if (w) [w refreshLabel];
    });
    (void)old;
}

- (void)relayout {
    // v36: 面板永不折叠/隐藏，v 键改为循环换角落，避免"隐藏后找不到"
    CGFloat W = 196.0, H = 40.0;
    self.view.frame = CGRectMake(0, 0, W, H);
    if (gBBPanelWin) {
        CGRect wf = gBBPanelWin.frame;
        wf.size.width = W;
        wf.size.height = H;
        gBBPanelWin.frame = wf;
    }
    self.btnMinus.hidden = NO;
    self.btnPlus.hidden = NO;
    self.spdLabel.hidden = NO;
    self.btnFold.hidden = NO;
    self.btnMinus.frame = CGRectMake(6, 4, 38, 32);
    self.spdLabel.frame = CGRectMake(46, 4, 62, 32);
    self.btnPlus.frame = CGRectMake(110, 4, 38, 32);
    self.btnFold.frame = CGRectMake(154, 4, 36, 32);
    [self.btnFold setTitle:@"⇄" forState:UIControlStateNormal];
    self.btnFold.backgroundColor = [UIColor colorWithRed:0.26 green:0.26 blue:0.30 alpha:1.0];
    self.btnFold.titleLabel.font = [UIFont boldSystemFontOfSize:18];
    [self refreshLabel];
}

- (void)bumpStep:(double)d {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    NSInteger v = BBBoostLevel() + (d > 0 ? 1 : -1);
    if (v < 2) v = 2;
    if (v > 4) v = 4;
    [ud setInteger:v forKey:@"BBBoostLevel"];
    [ud setBool:YES forKey:@"BBBoostOn"];  // v51: 点档位即表示启用，清除历史 1x 关闭状态
    [ud synchronize];
    [self refreshLabel];
    BBLog(@"[boost] level -> %ldx (re-enter game to apply)", (long)v);
}

- (void)startRepeat:(double)d {
    [self stopRepeat];
    __weak BBPanelVC *w = self;
    __block int64_t lastRealUs = BBRealWallUs();
    self.repeatTimer = [NSTimer scheduledTimerWithTimeInterval:0.12 repeats:YES block:^(NSTimer *t) {
        BBPanelVC *s = w;
        if (!s) { [t invalidate]; return; }
        int64_t now = BBRealWallUs();
        if (now - lastRealUs >= 110000LL) { lastRealUs = now; [s bumpStep:d]; }
    }];
}
- (void)stopRepeat {
    if (self.repeatTimer) { [self.repeatTimer invalidate]; self.repeatTimer = nil; }
}
- (void)onMinusDown {
    [self bumpStep:-0.25];
    [self startRepeat:-0.25];
}
- (void)onPlusDown {
    [self bumpStep:0.25];
    [self startRepeat:0.25];
}
- (void)onBtnUp { [self stopRepeat]; }
- (void)onMoveTap {
    [self stopRepeat];
    UIWindow *w = gBBPanelWin;
    if (!w) return;
    CGRect b = w.windowScene ? w.windowScene.coordinateSpace.bounds : [UIScreen mainScreen].bounds;
    CGFloat x = w.frame.origin.x, y = w.frame.origin.y;
    CGFloat right = b.size.width - w.frame.size.width - 10.0;
    CGFloat bottom = b.size.height - w.frame.size.height - 90.0;
    // 右上 -> 右下 -> 左上 -> 左下 -> 右上
    if (x > b.size.width / 2.0 && y < b.size.height / 2.0) { x = right; y = bottom; }
    else if (x > b.size.width / 2.0) { x = 10.0; y = 64.0; }
    else if (y < b.size.height / 2.0) { x = 10.0; y = bottom; }
    else { x = right; y = 64.0; }
    w.frame = CGRectMake(x, y, w.frame.size.width, w.frame.size.height);
    BBLog(@"[panel] move to %.0f,%.0f", x, y);
}
- (void)onResetTap {
    BBApplySpeedUI(1.0);
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    BOOL on = !([ud objectForKey:@"BBBoostOn"] && [ud boolForKey:@"BBBoostOn"]);
    [ud setBool:on forKey:@"BBBoostOn"];
    [ud synchronize];
    [self refreshLabel];
    [self showTip:on ? @"已开" : @"原速"];
    BBLog(@"[boost] switch -> %@ (re-enter game to apply)", on ? @"on" : @"1x");
}
- (void)onPan:(UIPanGestureRecognizer *)g {
    UIWindow *w = gBBPanelWin;
    if (!w) return;
    UIView *ref = w.superview ? w.superview : w;
    CGPoint t = [g translationInView:ref];
    [g setTranslation:CGPointZero inView:ref];
    CGRect f = w.frame;
    f.origin.x += t.x;
    f.origin.y += t.y;
    CGRect b = w.windowScene ? w.windowScene.coordinateSpace.bounds : [UIScreen mainScreen].bounds;
    f.origin.x = MAX(0.0, MIN(b.size.width - f.size.width, f.origin.x));
    f.origin.y = MAX(24.0, MIN(b.size.height - f.size.height, f.origin.y));
    w.frame = f;
}
@end

static void BBRefreshPanelLabel(void) {
    if (gBBPanelVC) [gBBPanelVC refreshLabel];
}

static void BBApplySpeedUI(double s) {
    s = BBClampSpeed(s);
    BBSetSpeed(s);
    [[NSUserDefaults standardUserDefaults] setObject:@(s) forKey:@"BBSpeed"];
    BBRefreshPanelLabel();
    BBLog(@"[speed] set %.2fx", s);
}

static UIWindowScene *BBFindScene(void) {
    for (UIScene *sc in [UIApplication sharedApplication].connectedScenes) {
        if ([sc isKindOfClass:[UIWindowScene class]] && sc.activationState == UISceneActivationStateForegroundActive)
            return (UIWindowScene *)sc;
    }
    for (UIScene *sc in [UIApplication sharedApplication].connectedScenes) {
        if ([sc isKindOfClass:[UIWindowScene class]]) return (UIWindowScene *)sc;
    }
    return nil;
}

static void BBEnsurePanel(void) {
    if (gBBPanelWin) return;
    UIWindowScene *sc = BBFindScene();
    if (!sc) return;
    UIWindow *w = [[UIWindow alloc] initWithWindowScene:sc];
    w.windowLevel = UIWindowLevelAlert + 100.0;
    w.backgroundColor = [UIColor clearColor];
    BBPanelVC *vc = [[BBPanelVC alloc] init];
    w.rootViewController = vc;
    CGFloat sw = sc.coordinateSpace.bounds.size.width;
    w.frame = CGRectMake(sw - 196.0 - 10.0, 64.0, 196.0, 40.0);
    w.hidden = NO;
    gBBPanelWin = w;
    gBBPanelVC = vc;
}

static void BBShowSpeedPanel(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        BBEnsurePanel();
        if (!gBBPanelWin) return;
        if (gBBPanelWin.hidden) {
            gBBPanelWin.hidden = NO;
            if (gBBPanelVC) [gBBPanelVC refreshLabel];
            BBLog(@"[panel] show");
        }
    });
}
static void BBHideSpeedPanel(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gBBPanelWin && !gBBPanelWin.hidden) {
            gBBPanelWin.hidden = YES;
            BBLog(@"[panel] hide");
        }
    });
}

static void (*gO_bbAppear)(id, SEL, BOOL) = NULL;
static void (*gO_bbDisappear)(id, SEL, BOOL) = NULL;
static BOOL BBIsGameVCName(NSString *cn) {
    if (!cn) return NO;
    return [cn containsString:@"BDPNativeGame"] || [cn containsString:@"BDPWKGame"] || [cn containsString:@"BDPGame"];
}
static void BBH_VCAppear(id self, SEL _cmd, BOOL anim) {
    if (gO_bbAppear) gO_bbAppear(self, _cmd, anim);
    @try {
        if (BBIsGameVCName(NSStringFromClass([self class]))) BBShowSpeedPanel();
    } @catch (NSException *e) { }
}
static void BBH_VCDisappear(id self, SEL _cmd, BOOL anim) {
    if (gO_bbDisappear) gO_bbDisappear(self, _cmd, anim);
    // v35: 广告/奖励页切换时不再隐藏悬浮窗（此前点广告后悬浮窗消失即由此触发）
}

static void BBInitSpeed(void) {
    if (gBBInTimeLoad) return;
    gBBInTimeLoad = 1;
    BBLoadTimers();
    gBBInTimeLoad = 0;
    double saved = 1.0;
    NSNumber *sv = [[NSUserDefaults standardUserDefaults] objectForKey:@"BBSpeed"];
    if (sv) saved = BBClampSpeed(sv.doubleValue);
    // v33 安全策略：每次启动固定 1.0x，只有用户手动点 +/- 才启用时间缩放，
    // 即使某次调速异常，重启 App 即可回到完全透传的安全态，不会陷入闪退循环。
    BBSetSpeed(1.0);
    gBBTimeInited = 1;
    BBLog(@"[speed] init safe=%d gtod=%p cg=%p nsec=%p mach=%p cont=%p tb=%u/%u saved=%.2f active=1.00",
          gBBTimeSafe, gBBRealGtod, gBBRealCg, gBBRealNsecNp, gBBRealMachAbs, gBBRealMachCont,
          gBBTimebase.numer, gBBTimebase.denom, saved);
}


// ================= v35: dyld chained-fixups GOT 重绑 =================
// 宿主主二进制使用 LC_DYLD_CHAINED_FIXUPS（iOS 15+ chained fixups），dyld __DATA,__interpose
// 对其导入指针不一定生效（v33/v34 变速无效的根因）。这里读取磁盘上的 chained-fixups 元数据，
// 算出主二进制（及其加载的 framework）里导入时间函数的准确指针槽地址，运行时直接重绑到我们的
// 替换函数。注意： dyld 绑定后内存里的 chain 字已被真实地址覆盖，必须读磁盘原元数据来遍历 chain。
typedef struct {
    const char *name;
    void *fn;
    uint32_t ordinal;
} BBGOTTarget;

static BBGOTTarget gBBGOTTargets[] = {
    {"_gettimeofday",           (void *)&BBGtod,      0xFFFFFFFFu},
    {"_clock_gettime",          (void *)&BBCg,        0xFFFFFFFFu},
    {"_clock_gettime_nsec_np",  (void *)&BBNsecNp,    0xFFFFFFFFu},
    {"_mach_absolute_time",     (void *)&BBMachTicks, 0xFFFFFFFFu},
    {"_mach_continuous_time",   (void *)&BBMachCont,  0xFFFFFFFFu},
    {"_CFAbsoluteTimeGetCurrent",(void *)&BBCFAbs,    0xFFFFFFFFu},
};
static const int gBBGOTTargetCount = (int)(sizeof(gBBGOTTargets) / sizeof(gBBGOTTargets[0]));

static int BBWriteSlot(void *slotAddr, void *newVal) {
    uintptr_t pg = (uintptr_t)slotAddr & ~(uintptr_t)(16384 - 1);
    int ok = (mprotect((void *)pg, 16384, PROT_READ | PROT_WRITE) == 0);
    if (!ok) {
        kern_return_t kr = vm_protect(mach_task_self(), (vm_address_t)pg, 16384, 0,
                                      VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
        ok = (kr == KERN_SUCCESS);
    }
    if (!ok) return 0;
    __atomic_store_n((void **)slotAddr, newVal, __ATOMIC_RELEASE);
    // 不恢复只读：保持可写，避免后续dyld再绑定时冲突；页仍属该image私有页
    return 1;
}

// v36 关键修复：chained-fixups 的 chain 字在 dyld 完成绑定后，内存中已被真实函数地址覆盖，
// 必须从磁盘原文件逐页读取 chain 字节来解析 bind/ordinal/next，再按同一偏移算出内存槽地址写入。
// v35 误读了内存槽，导致 isBind/ord 全错、slots=0，变速完全无效。
static uintptr_t gBBGotSeen[1024];
static int gBBGotSeenCnt = 0;
static int BBGotAlreadySeen(uintptr_t mh) {
    for (int i = 0; i < gBBGotSeenCnt; i++) if (gBBGotSeen[i] == mh) return 1;
    return 0;
}
static void BBGotMarkSeen(uintptr_t mh) {
    if (gBBGotSeenCnt < 1024 && !BBGotAlreadySeen(mh)) gBBGotSeen[gBBGotSeenCnt++] = mh;
}

static void BBRebindImage(uint32_t imgIdx) {
    const struct mach_header *mh = _dyld_get_image_header(imgIdx);
    const char *path = _dyld_get_image_name(imgIdx);
    if (!mh || !path || mh->magic != MH_MAGIC_64) return;
    if (BBGotAlreadySeen((uintptr_t)mh)) return;
    const struct mach_header_64 *mh64 = (const struct mach_header_64 *)mh;
    const struct load_command *lc = (const struct load_command *)(mh64 + 1);
    struct linkedit_data_command cfcmd;
    memset(&cfcmd, 0, sizeof(cfcmd));
    int found = 0;
    for (uint32_t i = 0; i < mh64->ncmds; i++) {
        if (lc->cmd == LC_DYLD_CHAINED_FIXUPS) {
            cfcmd = *(const struct linkedit_data_command *)lc;
            found = 1;
            break;
        }
        lc = (const struct load_command *)((const char *)lc + lc->cmdsize);
    }
    if (!found || cfcmd.datasize == 0 || cfcmd.datasize > 32 * 1024 * 1024) return;

    int fd = open(path, O_RDONLY);
    if (fd < 0) return;
    uint8_t *buf = (uint8_t *)malloc(cfcmd.datasize);
    if (!buf) { close(fd); return; }
    ssize_t got = pread(fd, buf, cfcmd.datasize, cfcmd.dataoff);
    if (got != (ssize_t)cfcmd.datasize) { free(buf); close(fd); return; }

    struct dyld_chained_fixups_header *fh = (struct dyld_chained_fixups_header *)buf;
    if (fh->fixups_version != 0) { free(buf); close(fd); return; }
    const char *starts = (const char *)buf + fh->starts_offset;
    const char *imports = (const char *)buf + fh->imports_offset;
    const char *symbols = (const char *)buf + fh->symbols_offset;
    uint32_t icnt = fh->imports_count;
    int impStride = (fh->imports_format == DYLD_CHAINED_IMPORT_ADDEND64) ? 16 :
                    ((fh->imports_format == DYLD_CHAINED_IMPORT_ADDEND) ? 8 : 4);
    for (int k = 0; k < gBBGOTTargetCount; k++) gBBGOTTargets[k].ordinal = 0xFFFFFFFFu;
    int matched = 0;
    for (uint32_t i = 0; i < icnt; i++) {
        uint32_t nameOff = 0;
        if (impStride == 16) {
            uint64_t w = *(const uint64_t *)(imports + (size_t)i * 16);
            nameOff = (uint32_t)(w >> 32);
        } else {
            uint32_t w = *(const uint32_t *)(imports + (size_t)i * impStride);
            nameOff = w >> 9;   // lib_ordinal:8, weak_import:1, name_offset:23
        }
        if (nameOff >= cfcmd.datasize - fh->symbols_offset) continue;
        const char *nm = symbols + nameOff;
        for (int k = 0; k < gBBGOTTargetCount; k++) {
            if (strcmp(nm, gBBGOTTargets[k].name) == 0) {
                gBBGOTTargets[k].ordinal = i;
                matched++;
                break;
            }
        }
    }
    BBGotMarkSeen((uintptr_t)mh);
    if (matched == 0) { free(buf); close(fd); return; }

    const struct dyld_chained_starts_in_image *si = (const struct dyld_chained_starts_in_image *)starts;
    uint32_t segCount = si->seg_count;
    uintptr_t imgBase = (uintptr_t)mh;
    int bound = 0, mprotFail = 0;
    for (uint32_t s = 0; s < segCount; s++) {
        uint32_t so = si->seg_info_offset[s];
        if (so == 0) continue;
        const struct dyld_chained_starts_in_segment *seg =
            (const struct dyld_chained_starts_in_segment *)(starts + so);
        uint16_t fmt = seg->pointer_format;
        uint16_t stride = 4;
        if (fmt == DYLD_CHAINED_PTR_ARM64E_USERLAND || fmt == DYLD_CHAINED_PTR_ARM64E_USERLAND24 ||
            fmt == 13 /* DYLD_CHAINED_PTR_ARM64E_SHARED_CACHE */) stride = 8;
        else if (fmt != DYLD_CHAINED_PTR_64 && fmt != DYLD_CHAINED_PTR_64_OFFSET) continue;
        uint32_t psz = seg->page_size;
        if (psz == 0 || psz > 65536) continue;
        uint8_t *pageDisk = (uint8_t *)malloc(psz);
        if (!pageDisk) continue;
        uint64_t segFileOff = (uint64_t)seg->segment_offset;
        uintptr_t segBase = imgBase + (uintptr_t)segFileOff;
        for (uint32_t pg = 0; pg < seg->page_count; pg++) {
            uint16_t startOff = seg->page_start[pg];
            if (startOff == 0xFFFF || (startOff & 0x8000)) continue; // NONE / MULTI
            uint64_t pageFileOff = segFileOff + (uint64_t)pg * psz;
            if (pread(fd, pageDisk, psz, (off_t)pageFileOff) != (ssize_t)psz) continue;
            uint32_t cur = startOff;
            for (int guard = 0; guard < 4096; guard++) {
                if ((size_t)cur + 8 > psz) break;
                uint64_t raw = *(const uint64_t *)(pageDisk + cur); // 磁盘原始 chain 字
                uint64_t next = 0;
                uint32_t ord = 0xFFFFFFFFu;
                int isBind = 0;
                if (fmt == DYLD_CHAINED_PTR_64 || fmt == DYLD_CHAINED_PTR_64_OFFSET) {
                    isBind = (int)((raw >> 63) & 1ULL);
                    next = (raw >> 51) & 0xFFFULL;
                    if (isBind) ord = (uint32_t)(raw & 0xFFFFFFULL);
                } else {
                    isBind = (int)((raw >> 62) & 1ULL);
                    next = (raw >> 51) & 0x7FFULL;
                    if (isBind) ord = (uint32_t)(raw & ((fmt == DYLD_CHAINED_PTR_ARM64E_USERLAND24) ? 0xFFFFFFULL : 0xFFFFULL));
                }
                if (isBind && ord < icnt) {
                    for (int k = 0; k < gBBGOTTargetCount; k++) {
                        if (gBBGOTTargets[k].ordinal == ord) {
                            void *slot = (void *)(segBase + (uintptr_t)pg * psz + cur);
                            void *orig = __atomic_load_n((void **)slot, __ATOMIC_ACQUIRE);
                            // 若 dyld 绑定的原指针不是我们自己的替换函数，即为 libsystem/CoreFoundation 真实实现
                            if (orig && orig != gBBGOTTargets[k].fn && orig != (void *)&BBGtod &&
                                orig != (void *)&BBCg && orig != (void *)&BBNsecNp &&
                                orig != (void *)&BBMachTicks && orig != (void *)&BBMachCont &&
                                orig != (void *)&BBCFAbs) {
                                if (k == 0) gBBRealGtod = (int (*)(struct timeval *, void *))orig;
                                else if (k == 1) gBBRealCg = (int (*)(clockid_t, struct timespec *))orig;
                                else if (k == 2) gBBRealNsecNp = (uint64_t (*)(clockid_t))orig;
                                else if (k == 3) gBBRealMachAbs = (uint64_t (*)(void))orig;
                                else if (k == 4) gBBRealMachCont = (uint64_t (*)(void))orig;
                                else if (k == 5) gBBRealCFAbs = (double (*)(void))orig;
                                gBBTimeSafe = 1;
                            }
                            if (BBWriteSlot(slot, gBBGOTTargets[k].fn)) bound++;
                            else mprotFail++;
                            break;
                        }
                    }
                }
                if (next == 0) break;
                cur += (uint32_t)(next * stride);
                if (cur >= psz) break;
            }
        }
        free(pageDisk);
    }
    free(buf);
    close(fd);
    if (bound > 0 || mprotFail > 0) {
        __atomic_fetch_add(&gBBCntGot, (uint64_t)bound, __ATOMIC_RELAXED);
        BBLog(@"[got] rebind %s slots=%d fail=%d", path, bound, mprotFail);
    }
}

static void BBInstallGOTRebind(void) {
    BBLoadTimers();
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) BBRebindImage(i);
    BBLog(@"[got] done total=%llu safe=%d real gtod=%p cg=%p nsec=%p mach=%p cont=%p cfabs=%p",
          (unsigned long long)__atomic_load_n(&gBBCntGot, __ATOMIC_RELAXED),
          gBBTimeSafe, gBBRealGtod, gBBRealCg, gBBRealNsecNp, gBBRealMachAbs, gBBRealMachCont, gBBRealCFAbs);
    // 延迟补扫：捕获进入游戏后动态加载的 framework / 小游戏引擎 dylib
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_LOW, 0), ^{
        BBLoadRealTimers();
        uint32_t n2 = _dyld_image_count();
        for (uint32_t i = 0; i < n2; i++) BBRebindImage(i);
        BBLog(@"[got] late total=%llu safe=%d", (unsigned long long)__atomic_load_n(&gBBCntGot, __ATOMIC_RELAXED), gBBTimeSafe);
    });
}

// ---------------- 状态汇总（每 10 秒一行） ----------------
static void BBTick(int n) {
    if (n <= 0) return;
    @try {
        int ok = 0, pc = 0, br = 0, jh = 0;
        @synchronized (gBBLock) { ok = gBBHookOK; pc = gBBPatchCnt; br = gBBBigReads; jh = __atomic_load_n(&gBBJSBootHits, __ATOMIC_RELAXED); }
        uint64_t c1 = __atomic_load_n(&gBBCntGtod, __ATOMIC_RELAXED);
        uint64_t c2 = __atomic_load_n(&gBBCntCg, __ATOMIC_RELAXED);
        uint64_t c3 = __atomic_load_n(&gBBCntNsec, __ATOMIC_RELAXED);
        uint64_t c4 = __atomic_load_n(&gBBCntMach, __ATOMIC_RELAXED);
        uint64_t c5 = __atomic_load_n(&gBBCntScaled, __ATOMIC_RELAXED);
        uint64_t c6 = __atomic_load_n(&gBBCntMain, __ATOMIC_RELAXED);
        uint64_t c7 = __atomic_load_n(&gBBCntGot, __ATOMIC_RELAXED);
        BBLog(@"[stat] up=%ld hooks=%d patches=%d bigReads=%d jsBoot=%d | spd=%.2f en=%d safe=%d got=%llu gtod=%llu cg=%llu nsec=%llu mach=%llu scaled=%llu main=%llu",
              (long)(time(NULL) - gBBCtorTime), ok, pc, br, jh, BBSpeedNow(), gBBTimeEnabled, gBBTimeSafe,
              (unsigned long long)c7, (unsigned long long)c1, (unsigned long long)c2, (unsigned long long)c3,
              (unsigned long long)c4, (unsigned long long)c5, (unsigned long long)c6);
        // 兜底：若悬浮窗被系统/广告页意外隐藏，自动恢复显示
        if (gBBPanelWin && gBBPanelWin.hidden) BBShowSpeedPanel();
    } @catch (NSException *e) { }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10.0 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_LOW, 0), ^{
        BBTick(n - 1);
    });
}

__attribute__((constructor)) static void BBInit(void) {
    @autoreleasepool {
        BBLoadTimers();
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
        NSUserDefaults *ud0 = [NSUserDefaults standardUserDefaults];
        if (![ud0 objectForKey:@"BBBoostInitV52"]) {
            [ud0 setBool:YES forKey:@"BBBoostOn"];   // v52: 清除历史版本遗留的 1x 关闭态
            [ud0 setInteger:3 forKey:@"BBBoostLevel"];
            [ud0 setBool:YES forKey:@"BBBoostInitV52"];
            [ud0 synchronize];
            BBLog(@"[boost] v52 first-run defaults: BBBoostOn=YES BBBoostLevel=3");
        }
        BBLog(@"==== BanBypass v52 (global 2/3/4x speed + on-panel hit status) loaded: pid=%d bundle=%@ ver=%@/%@ ====",
              getpid(), b.bundleIdentifier,
              [b objectForInfoDictionaryKey:@"CFBundleShortVersionString"],
              [b objectForInfoDictionaryKey:@"CFBundleVersion"]);
        BBLoadRealTimers();   // v40: GOT 重绑前先取得 libSystem 真实时间函数指针
        BBInstallGOTRebind();
        BBInitSpeed();
        BBInstallHooksOnce();
        // v32 兜底：若 4 秒内没触发小游戏页面 viewDidAppear，也把悬浮窗显示出来
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            if (!gBBPanelWin) {
                BBEnsurePanel();
                if (gBBPanelWin) BBLog(@"[panel] fallback show");
            }
        });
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
