// MiniAppAdReward v17 — 汽水专用：hook 真实类 BDARVLynxViewController，激励达成即 close
//
// v16（2026-12-06）：用户截图证实 videoAd:didClickCloseWithInfo: 命中（领奖链通），
//   缺的是主动关闭。hook show:retainTime:title:/videoAdDidLoadSuccess: 抓真实广告对象，
//   上报其类名+关闭方法；加载成功后延迟 6s 逐个尝试 close/dismiss/skip 方法
//   （真实方法调用，非坐标点击、非伪造领奖，领奖仍走原生回调）。
// v15 旧注释：
//
// v15（2026-12-06）：用户实测 v14「打开几秒后点不动，音乐还在放」。
//   根因=自建 windowLevel=3000 全屏透明 window 弹窗后没隐藏，吞掉所有触摸。
//   修复：加 MARHideAlertWindow()，OK handler + 自动消失 completion 都调用，
//   弹窗一消失立即 setHidden:YES + resignKeyWindow，恢复界面触摸。
// v14 旧注释：
//
// v14（2026-12-06）：用户实测 v13 广告页 0 弹窗。根因=广告页抢占 keyWindow，
//   普通 present 弹不出来。修复：自建 windowLevel=3000 的透明 UIWindow 弹窗；
//   所有关键事件写入 NSUserDefaults，下次启动弹窗回放（广告页弹窗失败的兜底通道）。
// v13 旧注释：
//
// v13（2026-12-06）：用户实测 v12 16/16 hook 装上、广告过程 0 命中 → 广告
//   不走 BDARewardedVideoAdController。改为 hook UIViewController viewDidAppear:，
//   广告页出现时扫描真实类并弹窗报类名，动态给真实类挂关闭/领奖 hook，
//   倒计时归零时发真实按钮事件（becomeEffective + close / showAlert + confirmClose:），
//   领奖走原生链，不伪造 sendVerifiedReward、不坐标点击、不自动关注。
//
// v12 旧注释：
//
// v12（2026-12-06）：截图证实 v11 已 dylib 加载 + 14/14 hook 装上，但 hook 命中时
//   只写角标没弹窗 → 测不出命中。v12：所有关键 hook 命中弹窗（去重+2s自动消失，
//   不挡广告），新增 continueCountDownText / setLeftTime: hook —— 倒计时归零才是
//   真正可关闭时机（startCountdownIfNeeded 是开始，那会儿 close 被内部状态拦）。
// v11：角标方案作废（需通知授权），改 UIAlert 弹窗自检。
// 以下为 v10 旧注释（角标，已废弃）：
//
// v10 角标含义（测试广告后按 Home 看汽水 App 图标角标数字）：
//   0        = dylib 根本没加载（注入/重签问题）
//   10       = dylib 活着，但一个 hook 都没装上
//   10~10+N  = 装上了 N 个 hook（正常约 13）
//   30       = startCountdownIfNeeded 触发（自动链启动）
//   40       = becomeEffective + close 调用了
//   50       = 原生 close 命中
//   60       = videoAd:didClickCloseWithInfo: 领奖回调命中
//   70       = 用户手动点了 closeBtnClick:（说明广告走别的控制器）
// 角标会随流程递增，取最大值，一次定位断点。
//
// v9 变更（2026-12-06）：
//   用户要求：只做汽水音乐；不再延迟，倒计时开始、广告进入可关闭阶段后立即领奖。
//   反汇编 BDARewardedVideoAdController 证实：
//     - 该类其实有 isEffective / becomeEffective（v7 注释误判为没有）；
//     - closeBtnClick: 与 confirmClose: 最终都 tail-call 同一个底层 `close`
//       （v16@0:8 无参）→ 直接调 close 可绕过 closeBtnClick 的 AB 状态检查；
//     - getCallBackInfo（@16@0:8）构造回传给小游戏的奖励字典 —— 改写它最直接。
//   v9 链：hook startCountdownIfNeeded → 下一次 runloop 立即
//     becomeEffective（标有效）→ close（原生关闭，走 videoAd:didClickCloseWithInfo:）
//     → v5 发奖 hook 改写 info + 调 App 发奖链；hook getCallBackInfo 改写回传参数。
//   规则表只保留汽水（删掉极速版 6 条）。默认延迟 0（无延迟）。
//
// v7 变更（2026-12-06）：修复 v6 自动跳过不生效。
//   v6 失败根因（查 all_methods_qishui.txt 方法表证实）：
//     1) v6 调 isEffective / becomeEffective，但 BDARewardedVideoAdController
//        根本没有这俩方法（只有 BDARewardedVideoAdBaseController 有
//        sendRewardWhenBecomeEffective / effectiveInspireTime）→ 两步全跳过；
//     2) v6 直接调 confirmClose:nil，跳过 closeBtnClick: → showAlert 链；
//        反汇编 closeBtnClick: 0x1006c6518 内有 cbnz w22 状态检查，
//        广告未到可关闭阶段时直接返回，所以直接 confirmClose 也无效。
//   v7 改成走完整原生链：
//     - hook startCountdownIfNeeded（倒计时开始＝广告可关闭时机，汽水 v16@0:8）
//       → 到点后自动调 closeBtnClick:nil（等价于点右上角关闭）
//     - hook showAlert（确认框弹出）→ 自动调 confirmClose:nil（等价于点确认）
//     - 全程 [AUTO] 日志，确认链是否走通
//   不调 isEffective / becomeEffective（不存在）；不模拟屏幕坐标点击。
//   开关：MARAutoSkip=0 关闭自动跳过；MARAutoSkipDelay=秒数（默认 1.5）。
//
// v5 变更（2026-12-06）：
//
// 适用范围：抖音极速版 41.3.0 + 汽水音乐 21.9.0（同一 dylib 两个宿主通吃）
//
// v5 变更（2026-12-06）：
//   用 dyld chained-fixup 解码器 dump 汽水主二进制 41854 个类，确认汽水的广告链
//   与极速版完全不同：
//     - 汽水没有 AWERewardedVideoManager / BDPGameRewardVideoAdSession
//     - 汽水小游戏广告关闭回调在 BDPGameVideoAdvertisementImplHg
//       videoAd:didClickCloseWithInfo:  (v32@0:8@16@24)
//     - 汽水发奖入口是 videoAdBecomeEffective: (v24@0:8@16)
//       和 onAdInspireSuccessForShow: (v24@0:8@16)
//     - BDAROpenRewardSession 有 videoAd:didClickCloseWithInfo: / broadcastWithEvent:params:
//       / reachEffectiveWillSendReward:index:
//     - BDPGameVideoAdvertisementImplHg 的 _onStateAdClosedWithAdUnitID:count:
//       是 2 参数，极速版是 count:mode: 3 参数 —— 分开两个 IMP，避免参数错位。
//   v5 规则表同时包含两个宿主的类；不存在的类 objc_getClass 返回 nil，自动跳过。
//
// 发奖方式：改 info 参数 + 调用 App 自己的 becomeEffective / inspireSuccess 链。
// 不做：模拟点关闭按钮、sendVerifiedReward 伪造领奖、自动关注、屏蔽更新。
// 引擎：method_setImplementation + C 函数 IMP，不链接 Substrate，不用 block IMP。

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <sys/time.h>

#pragma mark - 日志

static NSArray *MARLogPaths(void) {
    static NSArray *arr;
    static dispatch_once_t o;
    dispatch_once(&o, ^{
        NSString *home = NSHomeDirectory();
        arr = @[
            [home stringByAppendingPathComponent:@"Documents/MiniAppAdReward_log.txt"],
            [home stringByAppendingPathComponent:@"Library/Caches/MiniAppAdReward_log.txt"],
        ];
    });
    return arr;
}

static void MARAppendLine(NSString *path, NSString *line) {
    @try {
        NSFileManager *fm = [NSFileManager defaultManager];
        if (![fm fileExistsAtPath:path]) {
            [line writeToFile:path atomically:NO
                     encoding:NSUTF8StringEncoding error:NULL];
        } else {
            NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
            [fh seekToEndOfFile];
            [fh writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
            [fh closeFile];
        }
    } @catch (__unused NSException *e) { }
}

static void MARLog(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSString *line = [NSString stringWithFormat:@"[%@] %@\n", [NSDate date], msg];
    NSLog(@"[MAR] %@", msg);
    for (NSString *path in MARLogPaths()) MARAppendLine(path, line);
}

#pragma mark - v11 弹窗自检（不依赖通知权限，重签包里 100% 可见）

// 独立高层级 window：广告页会抢占 keyWindow，普通 keyWindow present 会弹不出来。
// 用自建 UIWindow + windowLevel=3000（高于系统 alert），任何页面都能盖住。
static id MARAlertWindow = nil;
static id MARAlertRootVC = nil;

// 关键：弹窗消失后必须隐藏 window，否则透明全屏 window 会吞掉所有触摸
// （v14 的 bug：能弹窗但界面点不动，音乐还在放）。
static void MARHideAlertWindow(void) {
    @try {
        if (!MARAlertWindow) return;
        ((void (*)(id, SEL, BOOL))objc_msgSend)(
            MARAlertWindow, @selector(setHidden:), YES);
        SEL rk = @selector(resignKeyWindow);
        if ([MARAlertWindow respondsToSelector:rk]) {
            ((void (*)(id, SEL))objc_msgSend)(MARAlertWindow, rk);
        }
    } @catch (__unused NSException *e) { }
}

static id MARPresentOnOwnWindow(id ac) {
    @try {
        Class WC = NSClassFromString(@"UIWindow");
        Class VC = NSClassFromString(@"UIViewController");
        Class SC = NSClassFromString(@"UIScreen");
        if (!WC || !VC || !SC) return nil;
        if (!MARAlertWindow) {
            id screen = [SC performSelector:@selector(mainScreen)];
            CGRect r = ((CGRect (*)(id, SEL))objc_msgSend)(screen, @selector(bounds));
            id w = ((id (*)(id, SEL, CGRect))objc_msgSend)(
                [WC alloc], @selector(initWithFrame:), r);
            ((void (*)(id, SEL, double))objc_msgSend)(w, @selector(setWindowLevel:), 3000.0);
            // 背景透明，不挡广告画面
            Class CL = NSClassFromString(@"UIColor");
            if (CL) {
                id clear = [CL performSelector:@selector(clearColor)];
                ((void (*)(id, SEL, id))objc_msgSend)(w, @selector(setBackgroundColor:), clear);
            }
            MARAlertWindow = w;
        }
        if (!MARAlertRootVC) {
            id vc = [[VC alloc] init];
            ((void (*)(id, SEL, id))objc_msgSend)(MARAlertWindow, @selector(setRootViewController:), vc);
            MARAlertRootVC = vc;
        }
        ((void (*)(id, SEL))objc_msgSend)(MARAlertWindow, @selector(makeKeyAndVisible));
        // 若上一个还在，先收掉
        id cur = [MARAlertRootVC valueForKey:@"presentedViewController"];
        if (cur) {
            ((void (*)(id, SEL, BOOL, id))objc_msgSend)(
                MARAlertRootVC, @selector(dismissViewControllerAnimated:completion:), NO, nil);
        }
        ((void (*)(id, SEL, id, BOOL, id))objc_msgSend)(
            MARAlertRootVC, @selector(presentViewController:animated:completion:), ac, YES, nil);
        return ac;
    } @catch (NSException *e) {
        MARLog(@"[ALERT] own-window exception: %@", e.reason);
        return nil;
    }
}

// 只弹一次，累积式：把整个流程状态拼成一条消息。
static NSInteger MARAlertSeen = 0;
static void MARAlertMsg(NSString *tag, NSString *detail) {
    // 用位掩码标记阶段，避免重复弹窗刷屏
    NSInteger bit = 1 << MARAlertSeen;
    MARAlertSeen++;
    MARLog(@"[ALERT#%ld %@] %@", (long)MARAlertSeen, tag, detail);
    dispatch_async(dispatch_get_main_queue(), ^{
        @try {
            Class AC = NSClassFromString(@"UIAlertController");
            Class UC = NSClassFromString(@"UIAlertAction");
            if (!AC || !UC) { MARLog(@"[ALERT] UIKit unavailable"); return; }
            NSString *title = [NSString stringWithFormat:@"MAR v17 · %ld", (long)bit];
            NSString *msg = [NSString stringWithFormat:@"%@\n%@", tag, detail];
            id ac = ((id (*)(Class, SEL, id, id, NSInteger))objc_msgSend)(
                AC, @selector(alertControllerWithTitle:message:preferredStyle:),
                title, msg, 1);
            if (!ac) { MARLog(@"[ALERT] ac nil"); return; }
            // OK handler：点确认时隐藏自建 window，恢复触摸
            void (^okHandler)(id) = ^(id __unused a) { MARHideAlertWindow(); };
            id action = ((id (*)(Class, SEL, id, NSInteger, id))objc_msgSend)(
                UC, @selector(actionWithTitle:style:handler:), @"OK", 0, okHandler);
            if (action && [ac respondsToSelector:@selector(addAction:)]) {
                [ac performSelector:@selector(addAction:) withObject:action];
            }
            id shown = MARPresentOnOwnWindow(ac);  // 自建 window，不依赖 keyWindow
            MARLog(@"[ALERT] shown #%ld ownWindow=%d", (long)MARAlertSeen, shown != nil);
            // 5 秒后自动消失（带 completion 隐藏 window，恢复触摸）
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5.0 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                @try {
                    if ([ac respondsToSelector:@selector(isBeingPresented)] &&
                        !((BOOL (*)(id, SEL))objc_msgSend)(ac, @selector(isBeingPresented))) return;
                    void (^done)(void) = ^{ MARHideAlertWindow(); };
                    ((void (*)(id, SEL, BOOL, id))objc_msgSend)(
                        ac, @selector(dismissViewControllerAnimated:completion:), YES, done);
                } @catch (__unused NSException *e) { MARHideAlertWindow(); }
            });
        } @catch (NSException *e) {
            MARLog(@"[ALERT] exception: %@", e.reason);
        }
    });
}

// 按 tag 去重：同一个 hook 只弹一次窗，避免广告倒计时刷屏
static NSMutableSet *MARAlertOnceSet = nil;
static void MARRecordEvent(NSString *tag, NSString *detail) {
    // 持久化到 NSUserDefaults，供下次启动回放（广告页弹窗失败时的兜底通道）
    @try {
        NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
        NSMutableArray *ev = [NSMutableArray arrayWithArray:
                              ([ud objectForKey:@"MAREvents"] ?: @[])];
        [ev addObject:[NSString stringWithFormat:@"%@ | %@", tag, detail]];
        if (ev.count > 40) [ev removeObjectsInRange:NSMakeRange(0, ev.count - 40)];
        [ud setObject:ev forKey:@"MAREvents"];
        [ud synchronize];
    } @catch (__unused NSException *e) { }
    MARLog(@"[EVENT] %@ | %@", tag, detail);
}
static void MARAlertOnce(NSString *tag, NSString *detail) {
    MARRecordEvent(tag, detail);   // 先落盘，再弹窗
    static dispatch_once_t o;
    dispatch_once(&o, ^{ MARAlertOnceSet = [NSMutableSet set]; });
    @synchronized (MARAlertOnceSet) {
        if ([MARAlertOnceSet containsObject:tag]) return;
        [MARAlertOnceSet addObject:tag];
    }
    MARAlertMsg(tag, detail);
}

#pragma mark - 开关

static BOOL MARModifyEnabled(void) {
    NSNumber *v = [[NSUserDefaults standardUserDefaults] objectForKey:@"MARModifyEnabled"];
    return v ? v.boolValue : YES;
}

static BOOL MARVerbose(void) {
    NSNumber *v = [[NSUserDefaults standardUserDefaults] objectForKey:@"MARVerbose"];
    return v ? v.boolValue : YES;
}

// 0=只记录；1=只改 info；2=改 info + 调 App 自己的发奖链；3=再强改 setFinished:YES
static NSInteger MARRewardMode(void) {
    NSNumber *v = [[NSUserDefaults standardUserDefaults] objectForKey:@"MARRewardMode"];
    return v ? v.integerValue : 2;
}

static BOOL MARCloseSeen = NO;

// v6: 自动跳过开关 + 延迟秒数
static BOOL MARAutoSkip(void) {
    NSNumber *v = [[NSUserDefaults standardUserDefaults] objectForKey:@"MARAutoSkip"];
    return v ? v.boolValue : YES;   // 默认开启自动跳过
}

static double MARAutoSkipDelay(void) {
    NSNumber *v = [[NSUserDefaults standardUserDefaults] objectForKey:@"MARAutoSkipDelay"];
    return v ? v.doubleValue : 0.0; // v9: 倒计时开始即关（默认 0 延迟）
}

#pragma mark - v10 角标自检（只增不减，免导日志）

static NSInteger MARBadgeMax = 0;
static void MARBadge(NSInteger n) {
    if (n <= MARBadgeMax) return;   // 只增不减
    MARBadgeMax = n;
    dispatch_async(dispatch_get_main_queue(), ^{
        @try {
            Class AC = NSClassFromString(@"UIApplication");
            id app = [AC performSelector:@selector(sharedApplication)];
            SEL sel = @selector(setApplicationIconBadgeNumber:);
            if (!app || ![app respondsToSelector:sel]) return;
            NSMethodSignature *sig = [app methodSignatureForSelector:sel];
            if (!sig) return;
            NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
            [inv setSelector:sel];
            NSInteger val = n;
            [inv setArgument:&val atIndex:2];
            [inv invokeWithTarget:app];
        } @catch (__unused NSException *e) { }
    });
}

#pragma mark - 对象描述

static NSString *MARDescribe(id obj) {
    if (!obj) return @"(nil)";
    @try {
        if ([obj isKindOfClass:[NSDictionary class]]) {
            NSMutableArray *parts = [NSMutableArray array];
            for (id k in (NSDictionary *)obj) {
                [parts addObject:[NSString stringWithFormat:@"%@=%@", k,
                                  MARDescribe([(NSDictionary *)obj objectForKey:k])]];
            }
            return [NSString stringWithFormat:@"{%@}", [parts componentsJoinedByString:@", "]];
        }
        if ([obj isKindOfClass:[NSArray class]]) {
            NSMutableArray *parts = [NSMutableArray array];
            for (id v in (NSArray *)obj) [parts addObject:MARDescribe(v)];
            return [NSString stringWithFormat:@"[%@]", [parts componentsJoinedByString:@", "]];
        }
        if ([obj isKindOfClass:[NSString class]]) {
            return [NSString stringWithFormat:@"\"%@\"", (NSString *)obj];
        }
        if ([obj isKindOfClass:[NSNumber class]]) {
            return [NSString stringWithFormat:@"%@", (NSNumber *)obj];
        }
        return [NSString stringWithFormat:@"<%@: %@>", NSStringFromClass([obj class]), obj];
    } @catch (NSException *e) {
        return [NSString stringWithFormat:@"<describe error: %@>", e.reason];
    }
}

#pragma mark - info 参数改写

static NSArray *MAREndedKeys(void) {
    static NSArray *keys;
    static dispatch_once_t o;
    dispatch_once(&o, ^{
        keys = @[@"isEnded", @"ended", @"is_ended",
                 @"isEndedBySelf", @"is_ended_by_self",
                 @"isComplete", @"is_completed", @"complete",
                 @"isPlayFinished", @"playFinished", @"is_play_finished",
                 @"isEffective", @"effective", @"is_effective",
                 @"rewarded", @"isRewarded", @"is_rewarded",
                 @"isCanReward", @"canReward", @"can_reward"];
    });
    return keys;
}

static NSArray *MARFailKeys(void) {
    static NSArray *keys;
    static dispatch_once_t o;
    dispatch_once(&o, ^{
        keys = @[@"isSkip", @"skipped", @"is_skipped",
                 @"isIntercept", @"intercepted", @"is_intercept",
                 @"isFailed", @"failed", @"is_failed",
                 @"rewardGrantFailed", @"reward_grant_failed"];
    });
    return keys;
}

static NSMutableDictionary *MARMutateInfo(id info) {
    if (![info isKindOfClass:[NSDictionary class]]) return nil;
    NSDictionary *src = (NSDictionary *)info;
    NSMutableDictionary *m = nil;
    for (NSString *k in MAREndedKeys()) {
        id v = [src objectForKey:k];
        if (!v) continue;
        if ([v isKindOfClass:[NSNumber class]] && [v boolValue]) continue;
        if (!m) m = [src mutableCopy];
        [m setObject:@YES forKey:k];
        MARLog(@"  mutate %@ : %@ -> 1", k, MARDescribe(v));
    }
    for (NSString *k in MARFailKeys()) {
        id v = [src objectForKey:k];
        if (!v) continue;
        if ([v isKindOfClass:[NSNumber class]] && ![v boolValue]) continue;
        if (!m) m = [src mutableCopy];
        [m setObject:@NO forKey:k];
        MARLog(@"  mutate %@ : %@ -> 0", k, MARDescribe(v));
    }
    return m;
}

static void MARMutateObject(id obj) {
    if (!obj || [obj isKindOfClass:[NSDictionary class]] ||
        [obj isKindOfClass:[NSArray class]] ||
        [obj isKindOfClass:[NSString class]] ||
        [obj isKindOfClass:[NSNumber class]]) return;
    for (NSString *k in MAREndedKeys()) {
        @try {
            id v = [obj valueForKey:k];
            if (!v) continue;
            if ([v isKindOfClass:[NSNumber class]] && [v boolValue]) continue;
            [obj setValue:@YES forKey:k];
            MARLog(@"  KVC %@ -> 1 on %@", k, NSStringFromClass([obj class]));
        } @catch (NSException *e) { }
    }
    for (NSString *k in MARFailKeys()) {
        @try {
            id v = [obj valueForKey:k];
            if (!v) continue;
            [obj setValue:@NO forKey:k];
            MARLog(@"  KVC %@ -> 0 on %@", k, NSStringFromClass([obj class]));
        } @catch (NSException *e) { }
    }
}

#pragma mark - 发奖链（两个宿主通用）

static void MARGrantViaApp(id self, id videoAd, id passInfo) {
    // 1) 极速版：AWERewardedVideoManager → rewardVideoController
    //    videoAd:becomeEffectiveWithInfos:index:
    SEL eff3 = sel_registerName("videoAd:becomeEffectiveWithInfos:index:");
    id controller = nil;
    @try { controller = [self valueForKey:@"rewardVideoController"]; }
    @catch (NSException *e) { controller = nil; }

    if (controller && [controller respondsToSelector:eff3]) {
        NSInteger (*fn)(id, SEL, id, id, NSInteger) =
            (NSInteger (*)(id, SEL, id, id, NSInteger))objc_msgSend;
        NSInteger r = fn(controller, eff3, videoAd, passInfo, 0);
        MARLog(@"  => called controller videoAd:becomeEffectiveWithInfos:index: ret=%ld", (long)r);
        return;
    }
    if ([self respondsToSelector:eff3]) {
        NSInteger (*fn)(id, SEL, id, id, NSInteger) =
            (NSInteger (*)(id, SEL, id, id, NSInteger))objc_msgSend;
        NSInteger r = fn(self, eff3, videoAd, passInfo, 0);
        MARLog(@"  => called self videoAd:becomeEffectiveWithInfos:index: ret=%ld", (long)r);
        return;
    }

    // 2) 汽水：BDPGameVideoAdvertisementImplHg / BDAROpenRewardSession
    //    videoAdBecomeEffective: (v24@0:8@16)
    SEL eff1 = sel_registerName("videoAdBecomeEffective:");
    void (*fn1)(id, SEL, id) = (void (*)(id, SEL, id))objc_msgSend;
    if ([self respondsToSelector:eff1]) {
        fn1(self, eff1, videoAd);
        MARLog(@"  => called self videoAdBecomeEffective:");
        return;
    }
    if (controller && [controller respondsToSelector:eff1]) {
        fn1(controller, eff1, videoAd);
        MARLog(@"  => called controller videoAdBecomeEffective:");
        return;
    }

    // 3) 汽水备用：onAdInspireSuccessForShow: / onAdInspireSuccessForClose:
    SEL insp = sel_registerName("onAdInspireSuccessForShow:");
    if ([self respondsToSelector:insp]) {
        ((void (*)(id, SEL, id))objc_msgSend)(self, insp, videoAd);
        MARLog(@"  => called onAdInspireSuccessForShow:");
        return;
    }
    SEL insp2 = sel_registerName("onAdInspireSuccessForClose:");
    if ([self respondsToSelector:insp2]) {
        ((void (*)(id, SEL, id))objc_msgSend)(self, insp2, videoAd);
        MARLog(@"  => called onAdInspireSuccessForClose:");
        return;
    }
    MARLog(@"  !! no app reward selector found on %@", NSStringFromClass([self class]));
}

#pragma mark - 关闭回调关闭 hook（两个宿主共 6 个类）

static void MARHandleClose(id self, SEL _cmd, id videoAd, id info, const char *tag) {
    MARLog(@"[HIT] -[%@ %s]", NSStringFromClass([self class]), tag);
    MARBadge(60);
    MARAlertOnce(@"AD CLOSE CALLBACK",
        [NSString stringWithFormat:@"-[%@ %s] (关闭领奖回调命中)",
         NSStringFromClass([self class]), tag]);
    if (MARVerbose()) {
        MARLog(@"  videoAd=%@", MARDescribe(videoAd));
        MARLog(@"  info=%@", MARDescribe(info));
    }
    MARCloseSeen = YES;

    id passInfo = info;
    NSInteger mode = MARRewardMode();
    if (MARModifyEnabled() && mode >= 1) {
        NSMutableDictionary *m = MARMutateInfo(info);
        if (m) {
            passInfo = m;
            MARLog(@"  => passing MUTATED info");
        } else {
            MARMutateObject(info);
        }
    }

    if (MARModifyEnabled() && mode >= 2 && videoAd) {
        @try {
            MARGrantViaApp(self, videoAd, passInfo);
        } @catch (NSException *e) {
            MARLog(@"  grant EXCEPTION: %@", e.reason);
        }
    }
}

// 极速版：AWERewardedVideoManager
static void (*orig_reward_close)(id, SEL, id, id) = NULL;
static void hook_reward_close(id self, SEL _cmd, id videoAd, id info) {
    MARHandleClose(self, _cmd, videoAd, info, "videoAd:didClickCloseWithInfo:");
    if (orig_reward_close) orig_reward_close(self, _cmd, videoAd, info);
}

// v16: 扫描真实广告对象上的「关闭/跳过/有效」方法，弹窗上报
static NSString *MARScanAdMethods(id obj) {
    if (!obj) return @"(nil)";
    Class c = [obj class];
    NSMutableArray *hits = [NSMutableArray array];
    NSArray *keys = @[@"close", @"Close", @"dismiss", @"Dismiss", @"skip", @"Skip",
                      @"effective", @"Effective", @"countdown", @"Countdown",
                      @"reward", @"Reward"];
    unsigned int n = 0;
    Method *list = class_copyMethodList(c, &n);
    for (unsigned int i = 0; i < n; i++) {
        NSString *mn = NSStringFromSelector(method_getName(list[i]));
        for (NSString *k in keys) {
            if ([mn rangeOfString:k].location != NSNotFound) { [hits addObject:mn]; break; }
        }
    }
    if (list) free(list);
    // 也扫父类（广告对象多是继承的）
    Class sup = class_getSuperclass(c);
    if (sup && sup != [NSObject class]) {
        unsigned int m = 0;
        Method *l2 = class_copyMethodList(sup, &m);
        for (unsigned int i = 0; i < m; i++) {
            NSString *mn = NSStringFromSelector(method_getName(l2[i]));
            for (NSString *k in keys) {
                if ([mn rangeOfString:k].location != NSNotFound) { [hits addObject:mn]; break; }
            }
        }
        if (l2) free(l2);
    }
    return [NSString stringWithFormat:@"%@ : %@", NSStringFromClass(c),
            hits.count ? [hits componentsJoinedByString:@", "] : @"(no close/skip methods)"];
}

// 汽水小游戏广告实现类（v32@0:8@16@24）
static void (*orig_game_close)(id, SEL, id, id) = NULL;
static void hook_game_close(id self, SEL _cmd, id videoAd, id info) {
    // v16 上报真实广告对象（只在第一次命中时弹）
    MARAlertOnce(@"REAL AD OBJECT", MARScanAdMethods(videoAd));
    MARHandleClose(self, _cmd, videoAd, info, "videoAd:didClickCloseWithInfo:");
    if (orig_game_close) orig_game_close(self, _cmd, videoAd, info);
}

// v16: hook show:retainTime:title: —— 拿到展示的广告 VC，上报它的方法（找关闭落点）
static id (*orig_game_show)(id, SEL, id, NSInteger, id) = NULL;
static id hook_game_show(id self, SEL _cmd, id param, NSInteger retain, id title) {
    id vc = orig_game_show ? orig_game_show(self, _cmd, param, retain, title) : nil;
    MARAlertOnce(@"AD SHOW VC", MARScanAdMethods(vc));
    return vc;
}

// v16: hook videoAdDidLoadSuccess: —— 拿到真实广告对象，存全局供自动关闭用
static id MARRealAdVideo = nil;
static void MARAutoCloseRealAd(void);  // 前向声明（定义在下方）
static BOOL MARLynxDidClose = NO;      // v17 前向声明（定义在下方）
static void MARLynxTryClose(id vc);    // v17 前向声明
static void (*orig_game_didLoad)(id, SEL, id) = NULL;
static void hook_game_didLoad(id self, SEL _cmd, id videoAd) {
    MARRealAdVideo = videoAd;
    MARLynxDidClose = NO;   // v17: 每个新广告重置关闭标志
    MARAlertOnce(@"AD OBJ LOADED", MARScanAdMethods(videoAd));
    if (orig_game_didLoad) orig_game_didLoad(self, _cmd, videoAd);
    // v17: 主触发改在 videoBecomeInspired（事件驱动，零延迟）。
    // 这里只做兜底：读广告真实 maxWatchTime，到点若还没关则强引用调用 close。
    // 不再用 __weak（v16 根因：6s 后对象释放导致 target=nil）。
    if (MARAutoSkip() && MARModifyEnabled()) {
        id strongAd = videoAd;   // 强引用兜住，避免释放
        double mw = 0;
        SEL mwSel = sel_registerName("maxWatchTime");
        if ([videoAd respondsToSelector:mwSel]) {
            mw = ((double (*)(id, SEL))objc_msgSend)(videoAd, mwSel);
        }
        double fallback = mw > 0 ? (mw + 1.0) : 16.0;  // 真实时长+1s；读不到则 16s 保守兜底
        MARLog(@"[V17] maxWatchTime=%.1f fallback=%.1f", mw, fallback);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(fallback * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            @autoreleasepool {
                MARLynxTryClose(strongAd);
            }
        });
    }
}

// v16: 通用「真实按钮事件」自动关闭 —— 扫描广告对象/控制器上的关闭方法逐个尝试。
// 不坐标点击、不伪造 sendVerifiedReward；领奖完全走原生回调链。
static void MARAutoCloseRealAd(void) {
    id target = MARRealAdVideo;
    if (!target) { MARLog(@"[AUTO16] no ad object, skip"); return; }
    MARLog(@"[AUTO16] try close on %@", NSStringFromClass([target class]));
    NSArray *cands = @[@"close", @"dismiss", @"closeAd", @"skip", @"skipAd",
                       @"closeBtnClick", @"closeButtonClicked", @"dismissAd"];
    for (NSString *m in cands) {
        SEL s = sel_registerName(m.UTF8String);
        if ([target respondsToSelector:s]) {
            @try {
                ((void (*)(id, SEL))objc_msgSend)(target, s);
                MARLog(@"[AUTO16] called -[%@ %@]", NSStringFromClass([target class]), m);
                MARAlertOnce(@"AUTO16 CLOSE TRY",
                    [NSString stringWithFormat:@"called -[%@ %@]", NSStringFromClass([target class]), m]);
                return; // 调一个就停，避免误触发多个
            } @catch (__unused NSException *e) { }
        }
    }
    MARAlertOnce(@"AUTO16 NO METHOD",
        [NSString stringWithFormat:@"no close method on %@", NSStringFromClass([target class])]);
}

// ==================== v17: 真实广告类 BDARVLynxViewController 精确关闭 ====================
// 截图证实：videoAdDidLoadSuccess: 的 videoAd 参数真实类 = BDARVLynxViewController，
// 它原生有 close / videoBecomeInspired / videoPlayOverWithPosition: / maxWatchTime。
// v16 失败根因：__weak 导致 6s 后对象释放 + 猜固定秒数。v17 改事件驱动，不用 weak。
// hook -[BDARVLynxViewController close] (v16@0:8)：确认原生关闭链真的走到
static void (*orig_lynx_close)(id, SEL) = NULL;
static void hook_lynx_close(id self, SEL _cmd) {
    MARAlertOnce(@"V17 NATIVE CLOSE", @"-[BDARVLynxViewController close] reached");
    MARLog(@"[V17] native close reached on %@", NSStringFromClass([self class]));
    MARLynxDidClose = YES;
    if (orig_lynx_close) orig_lynx_close(self, _cmd);
}

// 主动调一次真实 close（带防重入；调用前置位，避免 hook_lynx_close 递归触发）
static void MARLynxTryClose(id vc) {
    if (!vc || MARLynxDidClose) return;
    if (!MARAutoSkip() || !MARModifyEnabled()) return;
    SEL c = sel_registerName("close");
    if (![vc respondsToSelector:c]) {
        MARAlertOnce(@"V17 NO CLOSE", @"BDARVLynxViewController has no -close selector");
        return;
    }
    MARLynxDidClose = YES;
    MARAlertOnce(@"V17 CLOSE FIRED", @"call -[BDARVLynxViewController close] now");
    MARLog(@"[V17] fire -[BDARVLynxViewController close]");
    @try {
        ((void (*)(id, SEL))objc_msgSend)(vc, c);
    } @catch (__unused NSException *e) { }
}

// hook -[BDARVLynxViewController videoBecomeInspired] (v16@0:8)
// = 激励达成（可领奖、可关闭）→ 立即调原生 close，零延迟
static void (*orig_lynx_inspired)(id, SEL) = NULL;
static void hook_lynx_inspired(id self, SEL _cmd) {
    MARAlertOnce(@"V17 INSPIRED", @"videoBecomeInspired hit -> close now");
    MARLog(@"[V17] videoBecomeInspired hit on %@", NSStringFromClass([self class]));
    if (orig_lynx_inspired) orig_lynx_inspired(self, _cmd);
    MARLynxTryClose(self);
}

// hook -[BDARVLynxViewController videoPlayOverWithPosition:] (v24@0:8q16)：视频播完兜底
static void (*orig_lynx_playover)(id, SEL, long long) = NULL;
static void hook_lynx_playover(id self, SEL _cmd, long long pos) {
    MARLog(@"[V17] videoPlayOver pos=%lld on %@", pos, NSStringFromClass([self class]));
    if (orig_lynx_playover) orig_lynx_playover(self, _cmd, pos);
    MARLynxTryClose(self);
}

static void (*orig_open_close)(id, SEL, id, id) = NULL;
static void hook_open_close(id self, SEL _cmd, id videoAd, id info) {
    MARHandleClose(self, _cmd, videoAd, info, "videoAd:didClickCloseWithInfo:");
    if (orig_open_close) orig_open_close(self, _cmd, videoAd, info);
}

static void (*orig_app_close)(id, SEL, id, id) = NULL;
static void hook_app_close(id self, SEL _cmd, id videoAd, id info) {
    MARHandleClose(self, _cmd, videoAd, info, "videoAd:didClickCloseWithInfo:");
    if (orig_app_close) orig_app_close(self, _cmd, videoAd, info);
}

static void (*orig_page_close)(id, SEL, id, id) = NULL;
static void hook_page_close(id self, SEL _cmd, id videoAd, id info) {
    MARHandleClose(self, _cmd, videoAd, info, "videoAd:didClickCloseWithInfo:");
    if (orig_page_close) orig_page_close(self, _cmd, videoAd, info);
}

static void (*orig_mannor_close)(id, SEL, id, id) = NULL;
static void hook_mannor_close(id self, SEL _cmd, id videoAd, id info) {
    MARHandleClose(self, _cmd, videoAd, info, "videoAd:didClickCloseWithInfo:");
    if (orig_mannor_close) orig_mannor_close(self, _cmd, videoAd, info);
}

static void (*orig_lucky_close)(id, SEL, id, id) = NULL;
static void hook_lucky_close(id self, SEL _cmd, id videoAd, id info) {
    MARHandleClose(self, _cmd, videoAd, info, "videoAd:didClickCloseWithInfo:");
    if (orig_lucky_close) orig_lucky_close(self, _cmd, videoAd, info);
}

#pragma mark - broadcast（JSBridge 回传）

static void MARHandleBroadcast(id self, id event, id params) {
    MARLog(@"[HIT] -[%@ broadcastWithEvent:params:] event=%@",
           NSStringFromClass([self class]), MARDescribe(event));
    if (MARVerbose()) MARLog(@"  params=%@", MARDescribe(params));
    if (!MARModifyEnabled() || MARRewardMode() < 1) return;
    if ([event isKindOfClass:[NSString class]]) {
        NSString *ev = (NSString *)event;
        if ([ev rangeOfString:@"fail" options:NSCaseInsensitiveSearch].location != NSNotFound ||
            [ev rangeOfString:@"deny" options:NSCaseInsensitiveSearch].location != NSNotFound) {
            NSString *r = [ev stringByReplacingOccurrencesOfString:@"failed" withString:@""
                              options:NSCaseInsensitiveSearch range:NSMakeRange(0, ev.length)];
            r = [r stringByReplacingOccurrencesOfString:@"fail" withString:@""
                   options:NSCaseInsensitiveSearch range:NSMakeRange(0, r.length)];
            if (r.length > 0) {
                MARLog(@"  event %@ -> %@", ev, r);
                // 不能改不可变字符串指针内容，仅记录；info 侧改写才是实际生效点
            }
        }
    }
    NSMutableDictionary *m = MARMutateInfo(params);
    if (m) MARLog(@"  params would mutate (broadcast 原参数不可替换)");
    else MARMutateObject(params);
}

static void (*orig_reward_broadcast)(id, SEL, id, id) = NULL;
static void hook_reward_broadcast(id self, SEL _cmd, id event, id params) {
    MARHandleBroadcast(self, event, params);
    if (orig_reward_broadcast) orig_reward_broadcast(self, _cmd, event, params);
}

static void (*orig_open_broadcast)(id, SEL, id, id) = NULL;
static void hook_open_broadcast(id self, SEL _cmd, id event, id params) {
    MARHandleBroadcast(self, event, params);
    if (orig_open_broadcast) orig_open_broadcast(self, _cmd, event, params);
}

#pragma mark - 广告状态关闭（签名不同的两个版本）

// 汽水 2 参数：_onStateAdClosedWithAdUnitID:count:  v32@0:8@16q24
static void (*orig_closed2)(id, SEL, id, NSInteger) = NULL;
static void hook_closed2(id self, SEL _cmd, id unitID, NSInteger count) {
    MARLog(@"[HIT] -[%@ _onStateAdClosedWithAdUnitID:count:] unit=%@ count=%ld",
           NSStringFromClass([self class]), MARDescribe(unitID), (long)count);
    if (orig_closed2) orig_closed2(self, _cmd, unitID, count);
}

// 极速版 3 参数：_onStateAdClosedWithAdUnitID:count:mode:  v40@0:8@16q24@32
static void (*orig_closed3)(id, SEL, id, NSInteger, id) = NULL;
static void hook_closed3(id self, SEL _cmd, id unitID, NSInteger count, id mode) {
    MARLog(@"[HIT] -[%@ _onStateAdClosedWithAdUnitID:count:mode:] unit=%@ count=%ld mode=%@",
           NSStringFromClass([self class]), MARDescribe(unitID), (long)count, MARDescribe(mode));
    if (orig_closed3) orig_closed3(self, _cmd, unitID, count, mode);
}

#pragma mark - 回调 / 发奖标记

static void (*orig_invoke_cb)(id, SEL, id, id, id) = NULL;
static void hook_invoke_cb(id self, SEL _cmd, id state, id rewardedVideo, id extra) {
    MARLog(@"[HIT] -[%@ p_invokeVideoAdCallbackByState...] state=%@ extra=%@",
           NSStringFromClass([self class]), MARDescribe(state), MARDescribe(extra));
    if (orig_invoke_cb) orig_invoke_cb(self, _cmd, state, rewardedVideo, extra);
}

static void (*orig_setFinished)(id, SEL, BOOL) = NULL;
static void hook_setFinished(id self, SEL _cmd, BOOL finished) {
    MARLog(@"[HIT] -[%@ setFinished:%d]", NSStringFromClass([self class]), finished);
    if (!finished && MARCloseSeen && MARRewardMode() >= 3 && MARModifyEnabled()) {
        MARLog(@"  => force finished=YES");
        finished = YES;
    }
    if (orig_setFinished) orig_setFinished(self, _cmd, finished);
}

static void (*orig_reachEffective2)(id, SEL, id, NSInteger) = NULL;
static void hook_reachEffective2(id self, SEL _cmd, id model, NSInteger index) {
    MARLog(@"[HIT] -[%@ reachEffectiveWillSendReward:index:] index=%ld model=%@",
           NSStringFromClass([self class]), (long)index, MARDescribe(model));
    if (orig_reachEffective2) orig_reachEffective2(self, _cmd, model, index);
}

#pragma mark - v7 自动跳过（走完整原生链）

// 防重复：每个 vc 只自动触发一次关闭
static char MARAutoClosedKey;

// v9: 强制有效 + 直接调底层 close，绕开 closeBtnClick:/confirmClose: 的 AB 状态检查。
// 反汇编证实：closeBtnClick: 与 confirmClose: 最终都 tail-call 同一个无参 `close`，
// 所以直接 close 才是可靠的关闭落点；先 becomeEffective 保证 isEffective=YES 能发奖。
static void MARAutoGrantAndClose(id vc) {
    if (!vc) return;
    if (objc_getAssociatedObject(vc, &MARAutoClosedKey)) return;
    objc_setAssociatedObject(vc, &MARAutoClosedKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);

    MARLog(@"[AUTO] grant+close on %@", NSStringFromClass([vc class]));
    MARBadge(40);
    MARAlertOnce(@"AUTO FIRED",
        [NSString stringWithFormat:@"grant+close on %@", NSStringFromClass([vc class])]);

    // 1) 强制标记为已有效观看（本来要播完才 isEffective=YES）
    SEL isEff = sel_registerName("isEffective");
    BOOL eff = NO;
    if ([vc respondsToSelector:isEff]) {
        eff = ((BOOL (*)(id, SEL))objc_msgSend)(vc, isEff);
    }
    if (!eff && [vc respondsToSelector:sel_registerName("becomeEffective")]) {
        ((void (*)(id, SEL))objc_msgSend)(vc, sel_registerName("becomeEffective"));
        MARLog(@"[AUTO]   becomeEffective called");
    } else {
        MARLog(@"[AUTO]   isEffective already=%d", eff);
    }

    // 2) 直接调底层无参 close → 走原生 videoAd:didClickCloseWithInfo: → v5 发奖 hook
    SEL cl = sel_registerName("close");
    if ([vc respondsToSelector:cl]) {
        ((void (*)(id, SEL))objc_msgSend)(vc, cl);
        MARLog(@"[AUTO]   close called");
    } else {
        MARLog(@"[AUTO]   !! no close selector on %@", NSStringFromClass([vc class]));
    }
}

// hook startCountdownIfNeeded（v16@0:8）：倒计时开始＝广告进入可关闭阶段
// v9：0 延迟，下一次 runloop 立即领奖关闭
static void (*orig_vc_countdown)(id, SEL) = NULL;
static void hook_vc_countdown(id self, SEL _cmd) {
    MARLog(@"[AUTO] -[%@ startCountdownIfNeeded] -> immediate grant+close",
           NSStringFromClass([self class]));
    MARBadge(30);
    MARAlertOnce(@"COUNTDOWN HIT",
        [NSString stringWithFormat:@"-[%@ startCountdownIfNeeded] (ad可关闭阶段)",
         NSStringFromClass([self class])]);
    if (orig_vc_countdown) orig_vc_countdown(self, _cmd);
    if (!MARAutoSkip() || !MARModifyEnabled()) return;
    __weak id weakSelf = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            id vc = weakSelf;
            if (vc) MARAutoGrantAndClose(vc);
            else MARLog(@"[AUTO] vc deallocated at countdown, skip");
        }
    });
}

// hook viewDidAppear: 兜底（若 startCountdownIfNeeded 不触发，短延迟再试）
static void (*orig_vc_viewDidAppear)(id, SEL, BOOL) = NULL;
static void hook_vc_viewDidAppear(id self, SEL _cmd, BOOL animated) {
    if (orig_vc_viewDidAppear) orig_vc_viewDidAppear(self, _cmd, animated);
    if (!MARAutoSkip() || !MARModifyEnabled()) return;
    double fallback = MARAutoSkipDelay() + 1.0;
    MARLog(@"[AUTO] -[%@ viewDidAppear:] animated=%d (fallback in %.1fs)",
           NSStringFromClass([self class]), animated, fallback);
    __weak id weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,
                                 (int64_t)(fallback * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        @autoreleasepool {
            id vc = weakSelf;
            if (vc) MARAutoGrantAndClose(vc);
        }
    });
}

// hook showAlert（v16@0:8）：确认框弹出 → 自动点确认（confirmClose: v24@0:8@16）
static void (*orig_vc_showAlert)(id, SEL) = NULL;
static void hook_vc_showAlert(id self, SEL _cmd) {
    MARLog(@"[AUTO] -[%@ showAlert]", NSStringFromClass([self class]));
    MARAlertOnce(@"SHOW ALERT HIT",
        [NSString stringWithFormat:@"-[%@ showAlert] (确认框弹出)",
         NSStringFromClass([self class])]);
    if (orig_vc_showAlert) orig_vc_showAlert(self, _cmd);
    if (!MARAutoSkip() || !MARModifyEnabled()) return;
    __weak id weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.15 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        @autoreleasepool {
            id vc = weakSelf;
            if (!vc) return;
            // v9: 弹窗兜底直接走 grant+close（内含防重复），不再裸调 confirmClose:
            MARAutoGrantAndClose(vc);
        }
    });
}

// v10 诊断：hook 右上角关闭按钮点击，区分「用户手动关」vs「自动链」
static void (*orig_vc_closeBtn)(id, SEL, id) = NULL;
static void hook_vc_closeBtn(id self, SEL _cmd, id sender) {
    MARLog(@"[AUTO] -[%@ closeBtnClick:] (button tapped)", NSStringFromClass([self class]));
    MARBadge(70);
    MARAlertOnce(@"CLOSE BTN TAPPED",
        [NSString stringWithFormat:@"-[%@ closeBtnClick:] (手动点了右上角)",
         NSStringFromClass([self class])]);
    if (orig_vc_closeBtn) orig_vc_closeBtn(self, _cmd, sender);
}

// v8 诊断：close 是 closeBtnClick/confirmClose 最终都走的方法，打印真实命中
static void (*orig_vc_close)(id, SEL) = NULL;
static void hook_vc_close(id self, SEL _cmd) {
    MARLog(@"[AUTO] -[%@ close] (native close chain reached)", NSStringFromClass([self class]));
    MARBadge(50);
    MARAlertOnce(@"NATIVE CLOSE HIT",
        [NSString stringWithFormat:@"-[%@ close] (广告真的在关)",
         NSStringFromClass([self class])]);
    if (orig_vc_close) orig_vc_close(self, _cmd);
}

// v12 关键：continueCountDownText 是「14秒后可领奖励」倒计时的真实 tick。
// startCountdownIfNeeded 只在开始调一次，那会儿广告还没到可关闭阶段，
// 直接 close 会被 closeBtnClick: 内部的 cbnz 状态检查拦掉 —— 这就是 v6~v11
// 一直「要手动关」的根因。真正可关闭时机是 leftTime 归零。
static void (*orig_vc_countTick)(id, SEL) = NULL;
static void hook_vc_countTick(id self, SEL _cmd) {
    if (orig_vc_countTick) orig_vc_countTick(self, _cmd);
    MARAlertOnce(@"COUNTDOWN TICK HIT",
        [NSString stringWithFormat:@"-[%@ continueCountDownText] (倒计时在走)",
         NSStringFromClass([self class])]);
    if (!MARAutoSkip() || !MARModifyEnabled()) return;
    // 读 leftTime，归零即到达可关闭阶段
    NSInteger lt = -1;
    SEL gl = sel_registerName("leftTime");
    if ([self respondsToSelector:gl]) {
        lt = ((NSInteger (*)(id, SEL))objc_msgSend)(self, gl);
    }
    MARLog(@"[AUTO] continueCountDownText leftTime=%ld", (long)lt);
    if (lt <= 0) {
        MARLog(@"[AUTO] leftTime reached 0 -> grant+close NOW");
        MARAutoGrantAndClose(self);
    }
}

// v12: setLeftTime: 直接拦截剩余时间赋值，归零瞬间触发（最准的时机）
static void (*orig_vc_setLeft)(id, SEL, NSInteger) = NULL;
static void hook_vc_setLeft(id self, SEL _cmd, NSInteger lt) {
    MARAlertOnce(@"SET LEFT TIME HIT",
        [NSString stringWithFormat:@"-[%@ setLeftTime:%ld]",
         NSStringFromClass([self class]), (long)lt]);
    if (orig_vc_setLeft) orig_vc_setLeft(self, _cmd, lt);
    if (lt <= 0 && MARAutoSkip() && MARModifyEnabled()) {
        MARLog(@"[AUTO] setLeftTime:%ld -> grant+close NOW", (long)lt);
        MARAutoGrantAndClose(self);
    }
}

// v9: getCallBackInfo 构造回传给小游戏的奖励字典 —— 改这里最直接影响领奖结果
static id (*orig_vc_callback)(id, SEL) = NULL;
static id hook_vc_callback(id self, SEL _cmd) {
    id r = orig_vc_callback ? orig_vc_callback(self, _cmd) : nil;
    MARLog(@"[AUTO] -[%@ getCallBackInfo] raw -> %@", NSStringFromClass([self class]), MARDescribe(r));
    MARAlertOnce(@"REWARD CALLBACK HIT",
        [NSString stringWithFormat:@"-[%@ getCallBackInfo] (发奖回传)",
         NSStringFromClass([self class])]);
    if (MARModifyEnabled() && MARAutoSkip() && r) {
        NSMutableDictionary *m = MARMutateInfo(r);
        if (m) {
            MARLog(@"[AUTO]   getCallBackInfo MUTATED -> %@", MARDescribe(m));
            return m;
        }
        MARMutateObject(r);
    }
    return r;
}

#pragma mark - v13 全局 VC 探测：找出真机上真正的广告控制器类

// 用户实测：16/16 hook 全装上，广告过程一个 hook 都不命中 → 广告走的
// 不是 BDARewardedVideoAdController。v13 改为 hook UIViewController 基类，
// 广告页一出现就扫描它实现的方法，命中广告特征的弹窗报真实类名，
// 并动态把关闭/领奖 hook 装到这个真实类上。
static void (*orig_ui_viewDidAppear)(id, SEL, BOOL) = NULL;
static NSMutableSet *MARProbedClasses = nil;
static int MARAdVCHooks = 0;

// 判断一个 VC 是不是激励视频广告页：实现了这几个方法里的多个
static BOOL MARIsAdController(id vc) {
    NSArray *feat = @[@"closeBtnClick:", @"confirmClose:", @"showAlert",
                      @"getCallBackInfo", @"startCountdownIfNeeded",
                      @"continueCountDownText", @"isEffective", @"becomeEffective",
                      @"leftTime", @"setLeftTime:", @"videoAd:didClickCloseWithInfo:"];
    int hit = 0;
    for (NSString *s in feat) {
        if ([vc respondsToSelector:sel_registerName(s.UTF8String)]) hit++;
    }
    return hit >= 3;
}

// 动态给真实广告类装 hook（复用现有 hook 函数 + 独立 orig 槽）
static void (*dyn_close)(id, SEL) = NULL;
static void (*dyn_closeBtn)(id, SEL, id) = NULL;
static void (*dyn_showAlert)(id, SEL) = NULL;
static void (*dyn_confirm)(id, SEL, id) = NULL;
static id (*dyn_callback)(id, SEL) = NULL;
static void (*dyn_countdown)(id, SEL) = NULL;
static void (*dyn_setLeft)(id, SEL, NSInteger) = NULL;

static void dyn_hook_close(id self, SEL _cmd) {
    MARLog(@"[DYN] -[%@ close]", NSStringFromClass([self class]));
    MARAlertOnce(@"DYN CLOSE HIT", [NSString stringWithFormat:@"-[%@ close]", NSStringFromClass([self class])]);
    if (dyn_close) dyn_close(self, _cmd);
}
static void dyn_hook_closeBtn(id self, SEL _cmd, id sender) {
    MARLog(@"[DYN] -[%@ closeBtnClick:]", NSStringFromClass([self class]));
    MARAlertOnce(@"DYN CLOSE BTN", [NSString stringWithFormat:@"-[%@ closeBtnClick:]", NSStringFromClass([self class])]);
    if (dyn_closeBtn) dyn_closeBtn(self, _cmd, sender);
    // 真人按钮事件级自动关：倒计时归零后自动发一次 closeBtnClick + confirm
    if (MARAutoSkip() && MARModifyEnabled()) {
        __weak id w = self;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            @autoreleasepool {
                id vc = w; if (!vc) return;
                NSInteger lt = -1;
                SEL gl = sel_registerName("leftTime");
                if ([vc respondsToSelector:gl]) lt = ((NSInteger (*)(id, SEL))objc_msgSend)(vc, gl);
                if (lt <= 0) {
                    SEL be = sel_registerName("becomeEffective");
                    if ([vc respondsToSelector:be]) ((void (*)(id, SEL))objc_msgSend)(vc, be);
                    SEL cf = sel_registerName("confirmClose:");
                    if ([vc respondsToSelector:cf]) ((void (*)(id, SEL, id))objc_msgSend)(vc, cf, nil);
                    MARLog(@"[DYN] auto confirmClose sent (leftTime=%ld)", (long)lt);
                }
            }
        });
    }
}
static void dyn_hook_showAlert(id self, SEL _cmd) {
    MARLog(@"[DYN] -[%@ showAlert]", NSStringFromClass([self class]));
    MARAlertOnce(@"DYN SHOW ALERT", [NSString stringWithFormat:@"-[%@ showAlert]", NSStringFromClass([self class])]);
    if (dyn_showAlert) dyn_showAlert(self, _cmd);
    if (MARAutoSkip() && MARModifyEnabled()) {
        __weak id w = self;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.2 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            @autoreleasepool {
                id vc = w; if (!vc) return;
                SEL cf = sel_registerName("confirmClose:");
                if ([vc respondsToSelector:cf]) {
                    ((void (*)(id, SEL, id))objc_msgSend)(vc, cf, nil);
                    MARLog(@"[DYN] auto confirmClose after showAlert");
                    MARAlertOnce(@"DYN AUTO CONFIRM", @"auto confirmClose: sent after alert");
                }
            }
        });
    }
}
static void dyn_hook_confirm(id self, SEL _cmd, id sender) {
    MARLog(@"[DYN] -[%@ confirmClose:]", NSStringFromClass([self class]));
    MARAlertOnce(@"DYN CONFIRM HIT", [NSString stringWithFormat:@"-[%@ confirmClose:]", NSStringFromClass([self class])]);
    if (dyn_confirm) dyn_confirm(self, _cmd, sender);
}
static id dyn_hook_callback(id self, SEL _cmd) {
    id r = dyn_callback ? dyn_callback(self, _cmd) : nil;
    MARLog(@"[DYN] -[%@ getCallBackInfo] -> %@", NSStringFromClass([self class]), MARDescribe(r));
    MARAlertOnce(@"DYN REWARD CB", [NSString stringWithFormat:@"-[%@ getCallBackInfo]", NSStringFromClass([self class])]);
    return r;
}
static void dyn_hook_countdown(id self, SEL _cmd) {
    MARLog(@"[DYN] -[%@ startCountdownIfNeeded]", NSStringFromClass([self class]));
    MARAlertOnce(@"DYN COUNTDOWN", [NSString stringWithFormat:@"-[%@ startCountdownIfNeeded]", NSStringFromClass([self class])]);
    if (dyn_countdown) dyn_countdown(self, _cmd);
}
static void dyn_hook_setLeft(id self, SEL _cmd, NSInteger lt) {
    if (dyn_setLeft) dyn_setLeft(self, _cmd, lt);
    if (lt <= 0 && MARAutoSkip() && MARModifyEnabled()) {
        // 倒计时归零＝真正可关闭，发真实按钮事件链
        SEL be = sel_registerName("becomeEffective");
        if ([self respondsToSelector:be]) ((void (*)(id, SEL))objc_msgSend)(self, be);
        SEL cl = sel_registerName("close");
        if ([self respondsToSelector:cl]) ((void (*)(id, SEL))objc_msgSend)(self, cl);
        MARAlertOnce(@"DYN ZERO CLOSE", [NSString stringWithFormat:@"-[%@ setLeftTime:0] -> close", NSStringFromClass([self class])]);
    }
}

static void MARProbeAndHook(id vc) {
    Class c = [vc class];
    NSString *cn = NSStringFromClass(c);
    if (!MARProbedClasses) MARProbedClasses = [NSMutableSet set];
    @synchronized (MARProbedClasses) {
        if ([MARProbedClasses containsObject:cn]) return;
        [MARProbedClasses addObject:cn];
    }
    if (!MARIsAdController(vc)) {
        MARLog(@"[PROBE] %@ not ad VC", cn);
        return;
    }
    MARLog(@"[PROBE] *** AD CONTROLLER FOUND: %@ ***", cn);
    MARAlertOnce(@"AD VC FOUND", [NSString stringWithFormat:@"REAL class = %@\n(将模拟真实按钮关闭，领奖走原生)", cn]);

    // 动态挂钩：先检查方法是否存在（用 respondsToSelector 避免 class_getInstanceMethod 拿父类）
    #define DYNHOOK(SELNAME, HOOKFN, ORIGVAR, TYPE) do { \
        SEL s = sel_registerName(SELNAME); \
        Method m = class_getInstanceMethod(c, s); \
        if (m) { ORIGVAR = (TYPE)method_setImplementation(m, (IMP)HOOKFN); MARAdVCHooks++; \
                 MARLog(@"[PROBE] dyn hook -[%@ %@]", cn, SELNAME); } \
    } while(0)
    DYNHOOK("close", dyn_hook_close, dyn_close, void(*)(id,SEL));
    DYNHOOK("closeBtnClick:", dyn_hook_closeBtn, dyn_closeBtn, void(*)(id,SEL,id));
    DYNHOOK("showAlert", dyn_hook_showAlert, dyn_showAlert, void(*)(id,SEL));
    DYNHOOK("confirmClose:", dyn_hook_confirm, dyn_confirm, void(*)(id,SEL,id));
    DYNHOOK("getCallBackInfo", dyn_hook_callback, dyn_callback, id(*)(id,SEL));
    DYNHOOK("startCountdownIfNeeded", dyn_hook_countdown, dyn_countdown, void(*)(id,SEL));
    DYNHOOK("setLeftTime:", dyn_hook_setLeft, dyn_setLeft, void(*)(id,SEL,NSInteger));
    #undef DYNHOOK
}

// hook UIViewController(viewDidAppear:) —— 所有页面都会走，广告页出现即探测
static void hook_ui_viewDidAppear(id self, SEL _cmd, BOOL animated) {
    if (orig_ui_viewDidAppear) orig_ui_viewDidAppear(self, _cmd, animated);
    @try { MARProbeAndHook(self); } @catch (__unused NSException *e) { }
}

#pragma mark - 安装

typedef struct {
    const char *cls;
    const char *sel;
    void *hook;
    void **orig;
} MARRule;

static MARRule kRules[] = {
    // ===== v9: 只做汽水音乐 21.9.0（极速版规则已删除）=====
    {"BDPGameVideoAdvertisementImplHg", "videoAd:didClickCloseWithInfo:",
     (void *)hook_game_close, (void **)&orig_game_close},
    {"BDPGameVideoAdvertisementImplHg", "show:retainTime:title:",
     (void *)hook_game_show, (void **)&orig_game_show},
    {"BDPGameVideoAdvertisementImplHg", "videoAdDidLoadSuccess:",
     (void *)hook_game_didLoad, (void **)&orig_game_didLoad},

    // ===== v17: 真实广告类 BDARVLynxViewController 精确关闭（截图证实）=====
    {"BDARVLynxViewController", "videoBecomeInspired",
     (void *)hook_lynx_inspired, (void **)&orig_lynx_inspired},
    {"BDARVLynxViewController", "videoPlayOverWithPosition:",
     (void *)hook_lynx_playover, (void **)&orig_lynx_playover},
    {"BDARVLynxViewController", "close",
     (void *)hook_lynx_close, (void **)&orig_lynx_close},
    {"BDPGameVideoAdvertisementImplHg", "_onStateAdClosedWithAdUnitID:count:",
     (void *)hook_closed2, (void **)&orig_closed2},
    {"BDPAppVideoAdvertisementImpl", "videoAd:didClickCloseWithInfo:",
     (void *)hook_app_close, (void **)&orig_app_close},
    {"BDAROpenRewardSession", "videoAd:didClickCloseWithInfo:",
     (void *)hook_open_close, (void **)&orig_open_close},
    {"BDAROpenRewardSession", "broadcastWithEvent:params:",
     (void *)hook_open_broadcast, (void **)&orig_open_broadcast},
    {"BDARPageInternalRewardSession", "videoAd:didClickCloseWithInfo:",
     (void *)hook_page_close, (void **)&orig_page_close},
    {"BDMannorRewardVideoManager", "videoAd:didClickCloseWithInfo:",
     (void *)hook_mannor_close, (void **)&orig_mannor_close},
    {"BDUGLuckyADRewardVideoManager", "videoAd:didClickCloseWithInfo:",
     (void *)hook_lucky_close, (void **)&orig_lucky_close},

    // ===== v7 自动跳过（汽水 21.9.0：倒计时开始 → 点关闭 → 确认）=====
    {"BDARewardedVideoAdController", "startCountdownIfNeeded",
     (void *)hook_vc_countdown, (void **)&orig_vc_countdown},
    {"BDARewardedVideoAdController", "continueCountDownText",
     (void *)hook_vc_countTick, (void **)&orig_vc_countTick},
    {"BDARewardedVideoAdController", "setLeftTime:",
     (void *)hook_vc_setLeft, (void **)&orig_vc_setLeft},
    {"BDARewardedVideoAdController", "viewDidAppear:",
     (void *)hook_vc_viewDidAppear, (void **)&orig_vc_viewDidAppear},
    {"BDARewardedVideoAdController", "showAlert",
     (void *)hook_vc_showAlert, (void **)&orig_vc_showAlert},
    {"BDARewardedVideoAdController", "close",
     (void *)hook_vc_close, (void **)&orig_vc_close},
    {"BDARewardedVideoAdController", "closeBtnClick:",
     (void *)hook_vc_closeBtn, (void **)&orig_vc_closeBtn},
    {"BDARewardedVideoAdController", "getCallBackInfo",
     (void *)hook_vc_callback, (void **)&orig_vc_callback},

    // ===== v13: 全局 VC 探测（UIViewController 基类，找到真实广告类）=====
    {"UIViewController", "viewDidAppear:",
     (void *)hook_ui_viewDidAppear, (void **)&orig_ui_viewDidAppear},
};

static const int MARRuleCount = sizeof(kRules) / sizeof(kRules[0]);
static int MARInstallCount = 0;

static void MARInstallHooks(void) {
    for (int i = 0; i < MARRuleCount; i++) {
        MARRule *r = &kRules[i];
        if (*(void **)r->orig) continue;
        Class c = objc_getClass(r->cls);
        if (!c) continue;
        SEL s = sel_registerName(r->sel);
        Method m = class_getInstanceMethod(c, s);
        if (!m) continue;
        void *prev = (void *)method_setImplementation(m, (IMP)r->hook);
        *(void **)r->orig = prev;
        MARInstallCount++;
        MARBadge(10 + MARInstallCount);   // 10+N = 装上的 hook 数
        MARLog(@"[INSTALL] -[%s %s] (prev=%p)", r->cls, r->sel, prev);
    }
}

__attribute__((constructor)) static void MARInit(void) {
    @autoreleasepool {
        MARLog(@"==== MiniAppAdReward v17 (Qishui only + BDARVLynxViewController videoBecomeInspired -> close) loaded modify=%d verbose=%d mode=%ld autoSkip=%d delay=%.1f ====",
               MARModifyEnabled(), MARVerbose(), (long)MARRewardMode(),
               MARAutoSkip(), MARAutoSkipDelay());
        MARLog(@"==== dylib alive; log paths: %@", MARLogPaths());
        MARInstallHooks();
        // v14 启动回放：把上次广告期间记录的事件弹出来（广告页弹窗失败时的兜底通道）
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            @autoreleasepool {
                @try {
                    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
                    NSArray *ev = [ud objectForKey:@"MAREvents"];
                    if (ev.count > 0) {
                        MARAlertMsg(@"LAST SESSION EVENTS",
                            [ev componentsJoinedByString:@"\n"]);
                        [ud removeObjectForKey:@"MAREvents"];
                        [ud synchronize];
                    }
                } @catch (__unused NSException *e) { }
            }
        });
        // 启动弹窗 #1：证明 dylib 真的被加载了（不需要通知权限）
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.5 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            @autoreleasepool {
                MARAlertMsg(@"DYLIB LOADED",
                    [NSString stringWithFormat:@"tweak in memory. hooks now=%d/%d. Open a mini-game ad to test.",
                     MARInstallCount, MARRuleCount]);
            }
        });
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            @autoreleasepool {
                MARInstallHooks();
                MARLog(@"[STATUS] installed=%d/%d", MARInstallCount, MARRuleCount);
                MARAlertMsg(@"HOOKS INSTALLED",
                    [NSString stringWithFormat:@"installed %d/%d hooks. Play an ad: look for 'AD VC FOUND' popup = real ad class detected.",
                     MARInstallCount, MARRuleCount]);
            }
        });
    }
}
