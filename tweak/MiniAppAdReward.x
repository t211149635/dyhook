// MiniAppAdReward v5 — 小游戏激励视频「提前关闭仍发奖」通用版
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

static NSString *MARLogPath(void) {
    static NSString *p;
    static dispatch_once_t o;
    dispatch_once(&o, ^{
        p = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/MiniAppAdReward_log.txt"];
    });
    return p;
}

static void MARLog(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSString *line = [NSString stringWithFormat:@"[%@] %@\n", [NSDate date], msg];
    NSLog(@"[MAR] %@", msg);
    @try {
        NSFileManager *fm = [NSFileManager defaultManager];
        if (![fm fileExistsAtPath:MARLogPath()]) {
            [line writeToFile:MARLogPath() atomically:NO
                     encoding:NSUTF8StringEncoding error:NULL];
        } else {
            NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:MARLogPath()];
            [fh seekToEndOfFile];
            [fh writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
            [fh closeFile];
        }
    } @catch (__unused NSException *e) { }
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

// 汽水小游戏广告实现类（v32@0:8@16@24）
static void (*orig_game_close)(id, SEL, id, id) = NULL;
static void hook_game_close(id self, SEL _cmd, id videoAd, id info) {
    MARHandleClose(self, _cmd, videoAd, info, "videoAd:didClickCloseWithInfo:");
    if (orig_game_close) orig_game_close(self, _cmd, videoAd, info);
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

#pragma mark - 安装

typedef struct {
    const char *cls;
    const char *sel;
    void *hook;
    void **orig;
} MARRule;

static MARRule kRules[] = {
    // ===== 极速版 41.3.0 =====
    {"AWERewardedVideoManager", "videoAd:didClickCloseWithInfo:",
     (void *)hook_reward_close, (void **)&orig_reward_close},
    {"AWERewardedVideoManager", "broadcastWithEvent:params:",
     (void *)hook_reward_broadcast, (void **)&orig_reward_broadcast},
    {"BDPGameVideoAdvertisementImplHg", "_onStateAdClosedWithAdUnitID:count:mode:",
     (void *)hook_closed3, (void **)&orig_closed3},
    {"BDPAppVideoAdvertisementImpl", "p_invokeVideoAdCallbackByState:rewardedVideo:extarData:",
     (void *)hook_invoke_cb, (void **)&orig_invoke_cb},
    {"BDPGameRewardVideoAdSession", "setFinished:",
     (void *)hook_setFinished, (void **)&orig_setFinished},
    {"BDAROpenRewardSession", "reachEffectiveWillSendReward:index:",
     (void *)hook_reachEffective2, (void **)&orig_reachEffective2},

    // ===== 汽水音乐 21.9.0 =====
    {"BDPGameVideoAdvertisementImplHg", "videoAd:didClickCloseWithInfo:",
     (void *)hook_game_close, (void **)&orig_game_close},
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
        MARLog(@"[INSTALL] -[%s %s] (prev=%p)", r->cls, r->sel, prev);
    }
}

__attribute__((constructor)) static void MARInit(void) {
    @autoreleasepool {
        MARLog(@"==== MiniAppAdReward v5 loaded modify=%d verbose=%d mode=%ld ====",
               MARModifyEnabled(), MARVerbose(), (long)MARRewardMode());
        MARInstallHooks();
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            @autoreleasepool { MARInstallHooks(); }
        });
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            @autoreleasepool {
                MARInstallHooks();
                MARLog(@"[STATUS] installed=%d/%d", MARInstallCount, MARRuleCount);
            }
        });
    }
}
