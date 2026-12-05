// MiniAppAdReward — 抖音极速版小游戏激励视频「关闭后正常领奖」
//
// 目标：小游戏里的激励视频，用户关掉广告后仍由【小游戏服务端】按正常流程发奖。
//
// 与 AwemeNoAds 的根本区别（用户明确要求不用它的方式）：
//   * 不模拟点击跳过按钮（closeBtnClick: / sendActionsForControlEvents:）
//   * 不伪造宿主领奖（sendVerifiedReward / verifyRewardWithDuration）
//   * 不自动关注、不屏蔽更新、不注入设置面板
//   * 只改小游戏广告回调里「广告是否看完」的回传参数（isEnded）
//
// Hook 引擎：纯 Objective-C runtime（method_setImplementation + C 函数 IMP）。
//   不链接 libsubstrate / 不用 imp_implementationWithBlock，
//   避免 AwemeNoAds 那种 block IMP 特征。
//
// 母版：抖音极速版 41.3.0（com.ss.iphone.ugc.aweme.lite）
// 目标类来自 AwemeLiteCore.framework/AwemeLiteCore 离线符号扫描。
// 日志：App 沙盒 Documents/MiniAppAdReward_log.txt（可用爱思助手导出）

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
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
    NSString *line = [NSString stringWithFormat:@"[%@] %@\n",
                      [NSDate date], msg];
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

#pragma mark - 调试开关

// 默认开启改写。设为 NO 时只记录日志不改参数（用于第一次摸清真实结构）。
static BOOL MARModifyEnabled(void) {
    NSNumber *v = [[NSUserDefaults standardUserDefaults] objectForKey:@"MARModifyEnabled"];
    return v ? v.boolValue : YES;
}

// 日志详细程度：0=仅关键 1=全量（第一次建议 1）
static BOOL MARVerbose(void) {
    NSNumber *v = [[NSUserDefaults standardUserDefaults] objectForKey:@"MARVerbose"];
    return v ? v.boolValue : YES;
}

#pragma mark - 工具：对象描述

static NSString *MARDescribe(id obj) {
    if (!obj) return @"(nil)";
    @try {
        if ([obj isKindOfClass:[NSDictionary class]]) {
            NSMutableArray *parts = [NSMutableArray array];
            for (id k in (NSDictionary *)obj) {
                id v = [(NSDictionary *)obj objectForKey:k];
                [parts addObject:[NSString stringWithFormat:@"%@=%@", k, MARDescribe(v)]];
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

#pragma mark - 工具：isEnded 改写

// 广告「是否看完」的键名候选。按优先级排列；命中即写 YES。
static NSArray *MAREndedKeys(void) {
    static NSArray *keys;
    static dispatch_once_t o;
    dispatch_once(&o, ^{
        keys = @[
            @"isEnded", @"ended", @"is_ended",
            @"isEndedBySelf", @"is_ended_by_self",
            @"isComplete", @"is_completed", @"complete",
            @"isPlayFinished", @"playFinished", @"is_play_finished",
            @"isEffective", @"effective", @"is_effective",
            @"rewarded", @"isRewarded", @"is_rewarded",
            @"isCanReward", @"canReward", @"can_reward",
            @"rewardQuality", @"reward_type"
        ];
    });
    return keys;
}

// 表示「没看完 / 失败」的键，改成 YES 或改写值
static NSArray *MARFailKeys(void) {
    static NSArray *keys;
    static dispatch_once_t o;
    dispatch_once(&o, ^{
        keys = @[
            @"isSkip", @"skipped", @"is_skipped",
            @"isIntercept", @"intercepted", @"is_intercept",
            @"isFailed", @"failed", @"is_failed",
            @"rewardGrantFailed", @"reward_grant_failed"
        ];
    });
    return keys;
}

// 把一个字典里的结束标记改成 YES / 失败标记改成 NO。
// 输入不可变则 copy 成可变后返回；返回 nil 表示没做任何改动。
static NSMutableDictionary *MARMutateInfo(id info) {
    if (![info isKindOfClass:[NSDictionary class]]) return nil;
    NSDictionary *src = (NSDictionary *)info;
    NSMutableDictionary *m = nil;

    for (NSString *k in MAREndedKeys()) {
        id v = [src objectForKey:k];
        if (!v) continue;
        if ([v isKindOfClass:[NSNumber class]]) {
            if ([v boolValue]) continue;   // 已经是 YES
        } else if ([v isKindOfClass:[NSString class]]) {
            if ([[v lowercaseString] isEqualToString:@"true"] ||
                [v isEqualToString:@"1"]) continue;
        }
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

// 通过 KVC 尝试把自定义 model 对象的结束标记改成 YES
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

#pragma mark - Hook 实现

// ---- 1. BDAROpenRewardSession videoAd:didClickCloseWithInfo: ----
// 关闭回调：核心改写点。info 里带 reward_times / grant_reward_extra。
static void (*orig_session_didClose)(id, SEL, id, id) = NULL;

static void hook_session_didClose(id self, SEL _cmd, id videoAd, id info) {
    BOOL mod = MARModifyEnabled();
    MARLog(@"[HIT] -[BDAROpenRewardSession videoAd:didClickCloseWithInfo:]");
    if (MARVerbose()) {
        MARLog(@"  videoAd=%@", MARDescribe(videoAd));
        MARLog(@"  info=%@", MARDescribe(info));
    }
    id passInfo = info;
    if (mod) {
        NSMutableDictionary *m = MARMutateInfo(info);
        if (m) {
            passInfo = m;
            MARLog(@"  => passing MUTATED info");
        } else {
            MARMutateObject(info);
            if ([info isKindOfClass:[NSDictionary class]] == NO) {
                MARLog(@"  info is non-dictionary object; tried KVC");
            }
        }
        // 有些实现把结束标记放在 session 自身属性上
        @try {
            SEL endedSetter = sel_registerName("setIsEnded:");
            if ([self respondsToSelector:endedSetter]) {
                MARLog(@"  session setIsEnded:YES");
                ((void (*)(id, SEL, BOOL))objc_msgSend)(self, endedSetter, YES);
            }
        } @catch (NSException *e) { }
    } else {
        MARLog(@"  (modify disabled, log-only)");
    }
    if (orig_session_didClose) orig_session_didClose(self, _cmd, videoAd, passInfo);
}

// ---- 2. BDAROpenRewardSession broadcastWithEvent:params: ----
// JSBridge 回传：带 jsb_token / reward_grant / reward_grant_failed。
static void (*orig_session_broadcast)(id, SEL, id, id) = NULL;

static void hook_session_broadcast(id self, SEL _cmd, id event, id params) {
    BOOL mod = MARModifyEnabled();
    MARLog(@"[HIT] -[BDAROpenRewardSession broadcastWithEvent:params:] event=%@",
           MARDescribe(event));
    if (MARVerbose()) MARLog(@"  params=%@", MARDescribe(params));

    id passEvent = event;
    id passParams = params;

    if (mod) {
        // 事件名：失败 -> 成功
        if ([event isKindOfClass:[NSString class]]) {
            NSString *ev = (NSString *)event;
            if ([ev rangeOfString:@"fail" options:NSCaseInsensitiveSearch].location != NSNotFound ||
                [ev rangeOfString:@"deny" options:NSCaseInsensitiveSearch].location != NSNotFound ||
                [ev rangeOfString:@"block" options:NSCaseInsensitiveSearch].location != NSNotFound) {
                NSString *replaced = [ev stringByReplacingOccurrencesOfString:@"failed"
                                                                   withString:@""
                                                                     options:NSCaseInsensitiveSearch
                                                                       range:NSMakeRange(0, ev.length)];
                replaced = [replaced stringByReplacingOccurrencesOfString:@"fail"
                                                              withString:@""
                                                                options:NSCaseInsensitiveSearch
                                                                  range:NSMakeRange(0, replaced.length)];
                if (replaced.length > 0) {
                    passEvent = replaced;
                    MARLog(@"  event %@ -> %@", ev, replaced);
                }
            }
        }
        // params 里的结束标记
        NSMutableDictionary *m = MARMutateInfo(params);
        if (m) {
            passParams = m;
            MARLog(@"  => passing MUTATED params");
        } else {
            MARMutateObject(params);
        }
    }
    if (orig_session_broadcast) orig_session_broadcast(self, _cmd, passEvent, passParams);
}

// ---- 3. BDPGameVideoAdvertisementImplHg __commonVideoAd:didClickCloseWithInfo: ----
static void (*orig_impl_didClose)(id, SEL, id, id) = NULL;

static void hook_impl_didClose(id self, SEL _cmd, id ad, id info) {
    BOOL mod = MARModifyEnabled();
    MARLog(@"[HIT] -[BDPGameVideoAdvertisementImplHg __commonVideoAd:didClickCloseWithInfo:]");
    if (MARVerbose()) {
        MARLog(@"  ad=%@", MARDescribe(ad));
        MARLog(@"  info=%@", MARDescribe(info));
    }
    id passInfo = info;
    if (mod) {
        NSMutableDictionary *m = MARMutateInfo(info);
        if (m) { passInfo = m; MARLog(@"  => passing MUTATED info"); }
        else MARMutateObject(info);
    }
    if (orig_impl_didClose) orig_impl_didClose(self, _cmd, ad, passInfo);
}

// ---- 4. BDPGameVideoAdvertisementImplHg __handleRewardVideoCloseWithAdVideoModel: ----
static void (*orig_impl_handleClose)(id, SEL, id) = NULL;

static void hook_impl_handleClose(id self, SEL _cmd, id model) {
    BOOL mod = MARModifyEnabled();
    MARLog(@"[HIT] -[BDPGameVideoAdvertisementImplHg __handleRewardVideoCloseWithAdVideoModel:]");
    if (MARVerbose()) MARLog(@"  model=%@", MARDescribe(model));
    id passModel = model;
    if (mod) {
        NSMutableDictionary *m = MARMutateInfo(model);
        if (m) { passModel = m; MARLog(@"  => passing MUTATED model"); }
        else MARMutateObject(model);
    }
    if (orig_impl_handleClose) orig_impl_handleClose(self, _cmd, passModel);
}

// ---- 5. BDPGameVideoAdvertisementImplHg __commonVideoAdBecomeEffective:extraParameters:rewardIndex:callback: ----
// 生效回调：这里决定「是否算有效观看」，rewardIndex/callback 参与。
static void (*orig_impl_effective)(id, SEL, id, id, NSInteger, id) = NULL;

static void hook_impl_effective(id self, SEL _cmd, id ad, id extra, NSInteger rewardIndex, id callback) {
    MARLog(@"[HIT] -[BDPGameVideoAdvertisementImplHg __commonVideoAdBecomeEffective:...] rewardIndex=%ld",
           (long)rewardIndex);
    if (MARVerbose()) {
        MARLog(@"  extra=%@", MARDescribe(extra));
        MARLog(@"  callback=%@", MARDescribe(callback));
    }
    if (orig_impl_effective) orig_impl_effective(self, _cmd, ad, extra, rewardIndex, callback);
}

#pragma mark - 入口拦截诊断（v2）

// 默认只记录、不放行。设置 MAREntryBypass=1 才强制放行客户端拦截判定。
// 注意：服务端已经记账的风险无法靠本地放行消除，这个开关只用于定位拦截层。
static BOOL MAREntryBypass(void) {
    NSNumber *v = [[NSUserDefaults standardUserDefaults] objectForKey:@"MAREntryBypass"];
    return v ? v.boolValue : NO;
}

static BOOL MARLooksLikeRiskText(id obj) {
    if (!obj) return NO;
    NSString *s = nil;
    if ([obj isKindOfClass:[NSString class]]) s = (NSString *)obj;
    else s = MARDescribe(obj);
    if (!s) return NO;
    if (s.length > 20000) s = [s substringToIndex:20000];
    NSArray *kw = @[@"risk", @"punish", @"block", @"intercept", @"ban",
                    @"game/start", @"get_launch_info", @"环境检测", @"风险"];
    for (NSString *k in kw) {
        if ([s rangeOfString:k options:NSCaseInsensitiveSearch].location != NSNotFound) return YES;
    }
    return NO;
}

// ---- 6. BDPBlockEnterModel initWithShouldIntercept:reason: ----
static id (*orig_block_init2)(id, SEL, BOOL, id) = NULL;
static id hook_block_init2(id self, SEL _cmd, BOOL intercept, id reason) {
    MARLog(@"[ENTRY] -[BDPBlockEnterModel initWithShouldIntercept:reason:] intercept=%d reason=%@",
           intercept, MARDescribe(reason));
    BOOL pass = intercept;
    if (MAREntryBypass() && pass) {
        MARLog(@"[ENTRY]   => force intercept=NO (MAREntryBypass=1)");
        pass = NO;
    }
    id ret = orig_block_init2 ? orig_block_init2(self, _cmd, pass, reason) : nil;
    MARLog(@"[ENTRY]   ret=%@", MARDescribe(ret));
    return ret;
}

// ---- 7. BDPBlockEnterModel initWithShouldIntercept:reason:shouldReport: ----
static id (*orig_block_init3)(id, SEL, BOOL, id, BOOL) = NULL;
static id hook_block_init3(id self, SEL _cmd, BOOL intercept, id reason, BOOL report) {
    MARLog(@"[ENTRY] -[BDPBlockEnterModel initWithShouldIntercept:reason:shouldReport:] "
           @"intercept=%d reason=%@ report=%d",
           intercept, MARDescribe(reason), report);
    BOOL pass = intercept;
    if (MAREntryBypass() && pass) {
        MARLog(@"[ENTRY]   => force intercept=NO (MAREntryBypass=1)");
        pass = NO;
    }
    id ret = orig_block_init3 ? orig_block_init3(self, _cmd, pass, reason, report) : nil;
    MARLog(@"[ENTRY]   ret=%@", MARDescribe(ret));
    return ret;
}

// ---- 8. isShouldIntercept / shouldIntercept (BOOL getter) ----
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

// ---- 9. BDPBlockEnterService checkIfNeedBlockEnterWithUniqueID:... ----
static id (*orig_block_check)(id, SEL, id, id, id, id) = NULL;
static id hook_block_check(id self, SEL _cmd, id uid, id pagePath, id launchFrom, id entranceForm) {
    MARLog(@"[ENTRY] -[BDPBlockEnterService checkIfNeedBlockEnter...] "
           @"uid=%@ path=%@ from=%@ form=%@",
           MARDescribe(uid), MARDescribe(pagePath), MARDescribe(launchFrom), MARDescribe(entranceForm));
    id ret = orig_block_check ? orig_block_check(self, _cmd, uid, pagePath, launchFrom, entranceForm) : nil;
    MARLog(@"[ENTRY]   ret=%@", MARDescribe(ret));
    if (MAREntryBypass()) {
        MARLog(@"[ENTRY]   => return nil (MAREntryBypass=1)");
        return nil;
    }
    return ret;
}

// ---- 10. BDPNetworkMonitor logResponse: ----
static void (*orig_logResponse)(id, SEL, id) = NULL;
static void hook_logResponse(id self, SEL _cmd, id response) {
    if (MARVerbose() && MARLooksLikeRiskText(response)) {
        NSString *s = MARDescribe(response);
        if (s.length > 3000) s = [s substringToIndex:3000];
        MARLog(@"[ENTRY] -[BDPNetworkMonitor logResponse:] %@", s);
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
    {"BDAROpenRewardSession", "videoAd:didClickCloseWithInfo:",
     (void *)hook_session_didClose, (void **)&orig_session_didClose},
    {"BDAROpenRewardSession", "broadcastWithEvent:params:",
     (void *)hook_session_broadcast, (void **)&orig_session_broadcast},
    {"BDPGameVideoAdvertisementImplHg", "__commonVideoAd:didClickCloseWithInfo:",
     (void *)hook_impl_didClose, (void **)&orig_impl_didClose},
    {"BDPGameVideoAdvertisementImplHg", "__handleRewardVideoCloseWithAdVideoModel:",
     (void *)hook_impl_handleClose, (void **)&orig_impl_handleClose},
    {"BDPGameVideoAdvertisementImplHg", "__commonVideoAdBecomeEffective:extraParameters:rewardIndex:callback:",
     (void *)hook_impl_effective, (void **)&orig_impl_effective},
    // v2：入口拦截诊断（默认只记录）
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
    for (size_t i = 0; i < sizeof(kRules) / sizeof(kRules[0]); i++) {
        MARRule *r = &kRules[i];
        if (*(void **)r->orig) continue;          // 已装过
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
        MARLog(@"==== MiniAppAdReward v2 loaded modify=%d verbose=%d entryBypass=%d ====",
               MARModifyEnabled(), MARVerbose(), MAREntryBypass());
        MARInstallHooks();

        // AwemeLiteCore 是主可执行的直接依赖，constructor 时应已加载；
        // 延迟补一次兜底（KMP 类可能动态注册）。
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
