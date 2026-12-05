// MiniAppAdReward v3 — 抖音极速版小游戏激励视频「提前关闭仍发奖」
//
// v1/v2 失败根因（2026-12-05 用正确的 ObjC small-method-list 解析器证实）：
//   之前 hook 的类/方法组合在 41.3.0 里根本不存在：
//     - BDAROpenRewardSession 没有 videoAd:didClickCloseWithInfo: / broadcastWithEvent:params:
//       这两个 selector 的真实实现类是 AWERewardedVideoManager、BDARPageInternalRewardSession
//     - BDPGameVideoAdvertisementImplHg 没有 __commonVideoAd:didClickCloseWithInfo: 等
//       那组 __common* 方法属于 BDUGLuckyADRewardVideoManager（幸运猫）
//   → class_getInstanceMethod 返回 NULL，实际上 0 个 hook 安装成功，所以「完全没效果」。
//
// v3 改用从 __objc_methlist 直接解出的真实方法：
//   - AWERewardedVideoManager videoAd:didClickCloseWithInfo:   （真实关闭回调）
//   - AWERewardedVideoManager broadcastWithEvent:params:       （JSBridge 回传）
//   - AWERewardedVideoManager 的 rewardVideoController →
//       BDARewardedVideoAdBaseController videoAd:becomeEffectiveWithInfos:index:
//       （App 自己的「有效观看发奖」入口，不是 AwemeNoAds 的 sendVerifiedReward 伪造）
//   - BDPGameRewardVideoAdSession setFinished:                  （游戏侧会话完成标记）
//   - BDPGameVideoAdvertisementImplHg _onStateAdClosedWithAdUnitID:count:mode:
//   - BDPAppVideoAdvertisementImpl p_invokeVideoAdCallbackByState:rewardedVideo:extarData:
//
// 不做：模拟点关闭按钮、sendVerifiedReward 伪造宿主领奖、自动关注、屏蔽更新。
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

// 0=只记录；1=改 info 回调参数；2=再调用 App 自己的 becomeEffective 发奖链；3=再强制 setFinished:YES
static NSInteger MARRewardMode(void) {
    NSNumber *v = [[NSUserDefaults standardUserDefaults] objectForKey:@"MARRewardMode"];
    return v ? v.integerValue : 2;
}

static BOOL MAREntryBypass(void) {
    NSNumber *v = [[NSUserDefaults standardUserDefaults] objectForKey:@"MAREntryBypass"];
    return v ? v.boolValue : NO;
}

// 关闭回调已经来过 → 之后 session 的 setFinished:NO 才允许被改成 YES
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

#pragma mark - 真实关闭回调

// AWERewardedVideoManager videoAd:didClickCloseWithInfo:
static void (*orig_reward_close)(id, SEL, id, id) = NULL;
static void hook_reward_close(id self, SEL _cmd, id videoAd, id info) {
    MARLog(@"[HIT] -[AWERewardedVideoManager videoAd:didClickCloseWithInfo:]");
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

    // mode>=2：调用 App 自己的「有效观看发奖」链（不是伪造 sendVerifiedReward）
    if (mode >= 2 && videoAd) {
        @try {
            id controller = nil;
            @try { controller = [self valueForKey:@"rewardVideoController"]; }
            @catch (NSException *e) { controller = nil; }
            MARLog(@"  rewardVideoController=%@", MARDescribe(controller));
            SEL eff = sel_registerName("videoAd:becomeEffectiveWithInfos:index:");
            if (controller && [controller respondsToSelector:eff]) {
                NSInteger (*fn)(id, SEL, id, id, NSInteger) =
                    (NSInteger (*)(id, SEL, id, id, NSInteger))objc_msgSend;
                NSInteger r = fn(controller, eff, videoAd, passInfo, 0);
                MARLog(@"  => called videoAd:becomeEffectiveWithInfos:index: ret=%ld", (long)r);
            } else {
                MARLog(@"  controller does not respond; trying self");
                if ([self respondsToSelector:eff]) {
                    NSInteger (*fn)(id, SEL, id, id, NSInteger) =
                        (NSInteger (*)(id, SEL, id, id, NSInteger))objc_msgSend;
                    NSInteger r = fn(self, eff, videoAd, passInfo, 0);
                    MARLog(@"  => self becomeEffective ret=%ld", (long)r);
                }
            }
        } @catch (NSException *e) {
            MARLog(@"  becomeEffective EXCEPTION: %@", e.reason);
        }
    }

    if (orig_reward_close) orig_reward_close(self, _cmd, videoAd, passInfo);
}

// AWERewardedVideoManager broadcastWithEvent:params:
static void (*orig_reward_broadcast)(id, SEL, id, id) = NULL;
static void hook_reward_broadcast(id self, SEL _cmd, id event, id params) {
    MARLog(@"[HIT] -[AWERewardedVideoManager broadcastWithEvent:params:] event=%@",
           MARDescribe(event));
    if (MARVerbose()) MARLog(@"  params=%@", MARDescribe(params));
    id passEvent = event;
    id passParams = params;
    if (MARModifyEnabled() && MARRewardMode() >= 1) {
        if ([event isKindOfClass:[NSString class]]) {
            NSString *ev = (NSString *)event;
            if ([ev rangeOfString:@"fail" options:NSCaseInsensitiveSearch].location != NSNotFound ||
                [ev rangeOfString:@"deny" options:NSCaseInsensitiveSearch].location != NSNotFound) {
                NSString *r = [ev stringByReplacingOccurrencesOfString:@"failed" withString:@""
                                  options:NSCaseInsensitiveSearch range:NSMakeRange(0, ev.length)];
                r = [r stringByReplacingOccurrencesOfString:@"fail" withString:@""
                       options:NSCaseInsensitiveSearch range:NSMakeRange(0, r.length)];
                if (r.length > 0) { passEvent = r; MARLog(@"  event %@ -> %@", ev, r); }
            }
        }
        NSMutableDictionary *m = MARMutateInfo(params);
        if (m) { passParams = m; MARLog(@"  => passing MUTATED params"); }
        else MARMutateObject(params);
    }
    if (orig_reward_broadcast) orig_reward_broadcast(self, _cmd, passEvent, passParams);
}

#pragma mark - 游戏侧回调

// BDPGameVideoAdvertisementImplHg _onStateAdClosedWithAdUnitID:count:mode:
static void (*orig_hg_closed)(id, SEL, id, id, id) = NULL;
static void hook_hg_closed(id self, SEL _cmd, id unitID, id count, id mode) {
    MARLog(@"[HIT] -[BDPGameVideoAdvertisementImplHg _onStateAdClosed...] unit=%@ count=%@ mode=%@",
           MARDescribe(unitID), MARDescribe(count), MARDescribe(mode));
    if (orig_hg_closed) orig_hg_closed(self, _cmd, unitID, count, mode);
}

// BDPAppVideoAdvertisementImpl p_invokeVideoAdCallbackByState:rewardedVideo:extarData:
static id (*orig_invoke_cb)(id, SEL, id, id, id) = NULL;
static id hook_invoke_cb(id self, SEL _cmd, id state, id rewardedVideo, id extra) {
    MARLog(@"[HIT] -[BDPAppVideoAdvertisementImpl p_invokeVideoAdCallbackByState...] "
           @"state=%@ video=%@ extra=%@", MARDescribe(state), MARDescribe(rewardedVideo), MARDescribe(extra));
    id ret = orig_invoke_cb ? orig_invoke_cb(self, _cmd, state, rewardedVideo, extra) : nil;
    MARLog(@"  ret=%@", MARDescribe(ret));
    return ret;
}

// BDPGameRewardVideoAdSession setFinished:
static void (*orig_setFinished)(id, SEL, BOOL) = NULL;
static void hook_setFinished(id self, SEL _cmd, BOOL finished) {
    MARLog(@"[HIT] -[BDPGameRewardVideoAdSession setFinished:%d]", finished);
    if (!finished && MARCloseSeen && MARRewardMode() >= 3 && MARModifyEnabled()) {
        MARLog(@"  => force finished=YES");
        finished = YES;
    }
    if (orig_setFinished) orig_setFinished(self, _cmd, finished);
}

// BDAROpenRewardSession reachEffectiveWillSendReward:index: (日志，确认发奖链)
static void (*orig_reachEffective2)(id, SEL, id, NSInteger) = NULL;
static void hook_reachEffective2(id self, SEL _cmd, id model, NSInteger index) {
    MARLog(@"[HIT] -[BDAROpenRewardSession reachEffectiveWillSendReward:index:] index=%ld model=%@",
           (long)index, MARDescribe(model));
    if (orig_reachEffective2) orig_reachEffective2(self, _cmd, model, index);
}

#pragma mark - 入口拦截诊断（沿用 v2）

static BOOL MARLooksLikeRiskText(id obj) {
    if (!obj) return NO;
    NSString *s = [obj isKindOfClass:[NSString class]] ? (NSString *)obj : MARDescribe(obj);
    if (!s || s.length > 20000) return NO;
    for (NSString *k in @[@"risk", @"punish", @"block", @"intercept", @"ban",
                          @"game/start", @"get_launch_info", @"环境检测", @"风险"]) {
        if ([s rangeOfString:k options:NSCaseInsensitiveSearch].location != NSNotFound) return YES;
    }
    return NO;
}

static id (*orig_block_init2)(id, SEL, BOOL, id) = NULL;
static id hook_block_init2(id self, SEL _cmd, BOOL intercept, id reason) {
    MARLog(@"[ENTRY] initWithShouldIntercept:reason: intercept=%d reason=%@", intercept, MARDescribe(reason));
    BOOL pass = (MAREntryBypass() && intercept) ? NO : intercept;
    id ret = orig_block_init2 ? orig_block_init2(self, _cmd, pass, reason) : nil;
    return ret;
}

static id (*orig_block_init3)(id, SEL, BOOL, id, BOOL) = NULL;
static id hook_block_init3(id self, SEL _cmd, BOOL intercept, id reason, BOOL report) {
    MARLog(@"[ENTRY] initWithShouldIntercept:reason:shouldReport: intercept=%d reason=%@ report=%d",
           intercept, MARDescribe(reason), report);
    BOOL pass = (MAREntryBypass() && intercept) ? NO : intercept;
    id ret = orig_block_init3 ? orig_block_init3(self, _cmd, pass, reason, report) : nil;
    return ret;
}

static BOOL (*orig_isShouldIntercept)(id, SEL) = NULL;
static BOOL hook_isShouldIntercept(id self, SEL _cmd) {
    BOOL r = orig_isShouldIntercept ? orig_isShouldIntercept(self, _cmd) : NO;
    MARLog(@"[ENTRY] -[%@ isShouldIntercept] -> %d", NSStringFromClass([self class]), r);
    return MAREntryBypass() ? NO : r;
}

static BOOL (*orig_shouldIntercept)(id, SEL) = NULL;
static BOOL hook_shouldIntercept(id self, SEL _cmd) {
    BOOL r = orig_shouldIntercept ? orig_shouldIntercept(self, _cmd) : NO;
    MARLog(@"[ENTRY] -[%@ shouldIntercept] -> %d", NSStringFromClass([self class]), r);
    return MAREntryBypass() ? NO : r;
}

static id (*orig_block_check)(id, SEL, id, id, id, id) = NULL;
static id hook_block_check(id self, SEL _cmd, id uid, id pagePath, id launchFrom, id form) {
    MARLog(@"[ENTRY] checkIfNeedBlockEnter uid=%@ path=%@ from=%@ form=%@",
           MARDescribe(uid), MARDescribe(pagePath), MARDescribe(launchFrom), MARDescribe(form));
    id ret = orig_block_check ? orig_block_check(self, _cmd, uid, pagePath, launchFrom, form) : nil;
    MARLog(@"[ENTRY]   ret=%@", MARDescribe(ret));
    return MAREntryBypass() ? nil : ret;
}

static void (*orig_logResponse)(id, SEL, id) = NULL;
static void hook_logResponse(id self, SEL _cmd, id response) {
    if (MARVerbose() && MARLooksLikeRiskText(response)) {
        NSString *s = MARDescribe(response);
        if (s.length > 3000) s = [s substringToIndex:3000];
        MARLog(@"[ENTRY] BDPNetworkMonitor logResponse: %@", s);
    }
    if (orig_logResponse) orig_logResponse(self, _cmd, response);
}

#pragma mark - 安装

typedef struct {
    const char *cls;
    const char *sel;
    void *hook;
    void **orig;
} MARRule;

static MARRule kRules[] = {
    // v3：真实方法（从 __objc_methlist 解出）
    {"AWERewardedVideoManager", "videoAd:didClickCloseWithInfo:",
     (void *)hook_reward_close, (void **)&orig_reward_close},
    {"AWERewardedVideoManager", "broadcastWithEvent:params:",
     (void *)hook_reward_broadcast, (void **)&orig_reward_broadcast},
    {"BDPGameVideoAdvertisementImplHg", "_onStateAdClosedWithAdUnitID:count:mode:",
     (void *)hook_hg_closed, (void **)&orig_hg_closed},
    {"BDPAppVideoAdvertisementImpl", "p_invokeVideoAdCallbackByState:rewardedVideo:extarData:",
     (void *)hook_invoke_cb, (void **)&orig_invoke_cb},
    {"BDPGameRewardVideoAdSession", "setFinished:",
     (void *)hook_setFinished, (void **)&orig_setFinished},
    {"BDAROpenRewardSession", "reachEffectiveWillSendReward:index:",
     (void *)hook_reachEffective2, (void **)&orig_reachEffective2},
    // 入口诊断
    {"BDPBlockEnterModel", "initWithShouldIntercept:reason:",
     (void *)hook_block_init2, (void **)&orig_block_init2},
    {"BDPBlockEnterModel", "initWithShouldIntercept:reason:shouldReport:",
     (void *)hook_block_init3, (void **)&orig_block_init3},
    {"BDPBlockEnterModel", "isShouldIntercept",
     (void *)hook_isShouldIntercept, (void **)&orig_isShouldIntercept},
    {"BDPBlockEnterModel", "shouldIntercept",
     (void *)hook_shouldIntercept, (void **)&orig_shouldIntercept},
    {"BDPBlockEnterService", "checkIfNeedBlockEnterWithUniqueID:pagePath:launchFrom:entranceForm:",
     (void *)hook_block_check, (void **)&orig_block_check},
    {"BDPNetworkMonitor", "logResponse:",
     (void *)hook_logResponse, (void **)&orig_logResponse},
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
        MARLog(@"==== MiniAppAdReward v3 loaded modify=%d verbose=%d mode=%ld entryBypass=%d ====",
               MARModifyEnabled(), MARVerbose(), (long)MARRewardMode(), MAREntryBypass());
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
