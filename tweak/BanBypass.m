// BanBypass.m v26 — iOS 汽水音乐《守了个桥》(appid tt818df7301e82d58b02) 诊断版（只观察，不改任何数据）
//
// 真机反馈汇总：
//   v21/v22 装后进游戏仍弹窗（未见生效）；
//   v23/v24/v25 一进游戏整个 App 闪退；
//   v25 截图（进游戏前）：hk 全部 OK，但 cnt 全 0，dirs=2 pkg=0，沙盒大文件只有 template.js；
//   → 说明：① 封禁弹窗在 iOS 上的加载路径/JS 内容还没摸清；② 闪退可能是 v23+ 的改写/包装导致，
//            也可能是 overlay / 后台扫描 / 多开环境引起，需要用「不做任何修改」的版本二分定位。
//
// v26 原则：**纯观察、零修改**
//   1) 所有 hook 只计数/记录，绝不改参数、不改返回值、不包装 block、不写磁盘文件；
//   2) 监控范围扩大到真正的 JS 运行时入口与全部包读取器：
//      - JS 运行时：BDPRuntime loadScript/tryLoadScript/evaluateScript、BDPJCContext/BDPQJContext
//        evaluateScript:withSourceURL:、BDPWKGamePage evaluateScript:completion:、5 个 BusinessEngine
//        evaluateScript:pageID:dest:completion:；
//      - 解密器：BDPPkgFileDecrypter decryptFileWithName:data: / decryptedMutableData:inRange:、BDPSTTPKGDecrypter decrypt:/headerParse:；
//      - 包读取器：BDPODRXLoader（含 getDataWithFilePath...）、BDPODRXFileHandle、BDPSingleODRXFileHandle、
//        BDPODRFileHandle、BDPNativeAppPluginLoader、BDPDynamicPluginLoader、BDPExceptionLoader、BDPPushDebugFileHandle；
//   3) 一旦任何入口看到含 gmssbo6q / "openid_ban" 的 JS（NSData 或 NSString），把前后上下文片段写日志（[snip ...]），
//      并把整段 JS 另存到 Documents/bb_captured_game.js（仅首次，方便回传分析 iOS 真实 JS）；
//   4) 每 2 秒往日志写一行 [stat] 汇总（各 hook 计数 / jsSeen / 最近读到的 game 路径），闪退时看最后一行就能知道走到哪；
//   5) 崩溃捕获（SIGSEGV/ABRT/BUS/ILL/TRAP + 未捕获异常）写 Documents/banbypass_crash.log（镜像+偏移调用栈）；
//   6) 去掉 overlay 窗口、去掉后台沙盒扫描、去掉补丁包替换 —— 排除干扰，先确认是否还闪退。
// 不联网、不动服务器、不改存档、不修改游戏 JS。

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <dispatch/dispatch.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <unistd.h>
#import <time.h>
#import <string.h>
#import <ctype.h>
#import <signal.h>
#import <fcntl.h>
#import <execinfo.h>
#import <dlfcn.h>

static NSRecursiveLock *gBBLock = nil;
static NSString *gBBLogPath = nil;
static NSMutableDictionary<NSString *, NSNumber *> *gBBCnt = nil;
static NSMutableArray<NSString *> *gBBRecent = nil;
static NSString *gBBLastRd = @"-";
static NSString *gBBLastJs = @"-";
static NSMutableSet<NSString *> *gBBSnipDone = nil;
static int gBBHookOK = 0;
static volatile int gBBJsSeen = 0;
static int gBBJsDumped = 0;
static time_t gBBCtorTime = 0;
static char gBBCrashPath[600];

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
        if (gBBRecent) {
            NSString *shortMsg = msg.length > 96 ? [msg substringToIndex:96] : msg;
            [gBBRecent addObject:shortMsg];
            while (gBBRecent.count > 12) [gBBRecent removeObjectAtIndex:0];
        }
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

static void BBCnt(NSString *tag) {
    @synchronized (gBBCnt) {
        NSNumber *v = gBBCnt[tag];
        gBBCnt[tag] = @(v.intValue + 1);
    }
}

static int BBCntGet(NSString *tag) {
    @synchronized (gBBCnt) { return [gBBCnt[tag] intValue]; }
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

static BOOL BBObjOK(id o) {
    uintptr_t p = (uintptr_t)(__bridge void *)o;
    return p >= 0x10000 && (p & 3) == 0;
}

static NSString *BBSanitize(const uint8_t *p, NSUInteger len) {
    if (len > 260) len = 260;
    char tmp[264];
    for (NSUInteger i = 0; i < len; i++) {
        uint8_t c = p[i];
        tmp[i] = (c >= 32 && c < 127) ? (char)c : ' ';
    }
    tmp[len] = 0;
    return [NSString stringWithUTF8String:tmp];
}

// ---------------- JS 识别 / 片段日志 / 落盘 ----------------
static BOOL BBDataHasJS(const uint8_t *p, NSUInteger n) {
    if (!p || n < 16) return NO;
    return (BBMemmem(p, n, "gmssbo6q", 8) != NULL) ||
           (BBMemmem(p, n, "\"openid_ban\"", 12) != NULL);
}

// obj 为 NSString / NSData 时返回其字节与长度
static BOOL BBGetBytes(id obj, const uint8_t **outP, NSUInteger *outN) {
    if (!BBObjOK(obj)) return NO;
    if ([obj isKindOfClass:[NSData class]]) {
        NSData *d = (NSData *)obj;
        *outP = (const uint8_t *)d.bytes;
        *outN = d.length;
        return *outP != NULL;
    }
    if ([obj isKindOfClass:[NSString class]]) {
        NSString *s = (NSString *)obj;
        if (s.length < 16 || s.length > 40 * 1024 * 1024) return NO;
        const char *u = s.UTF8String;
        if (!u) return NO;
        *outP = (const uint8_t *)u;
        *outN = strlen(u);
        return *outN >= 16;
    }
    return NO;
}

static void BBLogSnipsOnce(NSString *tag, const uint8_t *p, NSUInteger n) {
    NSString *key = tag ?: @"?";
    @synchronized (gBBLock) {
        if ([gBBSnipDone containsObject:key]) return;
        [gBBSnipDone addObject:key];
    }
    NSUInteger gcnt = 0, ocnt = 0;
    NSMutableString *gpart = [NSMutableString string];
    NSMutableString *opart = [NSMutableString string];
    for (NSUInteger i = 0; i + 8 <= n && gcnt < 6; i++) {
        if (p[i] == 'g' && memcmp(p + i, "gmssbo6q", 8) == 0) {
            gcnt++;
            NSUInteger st = i > 110 ? i - 110 : 0;
            NSUInteger en = i + 180;
            if (en > n) en = n;
            [gpart appendFormat:@"\n  #%lu@%lu: %@", (unsigned long)gcnt, (unsigned long)i, BBSanitize(p + st, en - st)];
            i += 7;
        }
    }
    for (NSUInteger i = 0; i + 12 <= n && ocnt < 3; i++) {
        if (p[i] == '"' && memcmp(p + i, "\"openid_ban\"", 12) == 0) {
            ocnt++;
            NSUInteger st = i > 110 ? i - 110 : 0;
            NSUInteger en = i + 140;
            if (en > n) en = n;
            [opart appendFormat:@"\n  #%lu@%lu: %@", (unsigned long)ocnt, (unsigned long)i, BBSanitize(p + st, en - st)];
            i += 11;
        }
    }
    if (gcnt || ocnt) {
        BBLog(@"[snip %@] len=%lu gmssbo6q=%lu openid_ban=%lu%@%@",
              tag ?: @"?", (unsigned long)n, (unsigned long)gcnt, (unsigned long)ocnt, gpart, opart);
    }
}

// 发现含 JS 的数据：记录片段；首次把整段落盘到 Documents/bb_captured_game.js
static void BBMaybeCaptureJS(NSString *tag, const uint8_t *p, NSUInteger n) {
    if (!BBDataHasJS(p, n)) return;
    gBBJsSeen++;
    @synchronized (gBBLock) {
        gBBLastJs = [NSString stringWithFormat:@"%@ len=%lu", tag ?: @"?", (unsigned long)n];
    }
    BBLog(@"★ 发现 JS 数据 [%@] len=%lu (jsSeen=%d)", tag ?: @"?", (unsigned long)n, gBBJsSeen);
    BBLogSnipsOnce(tag, p, n);
    int doDump = 0;
    @synchronized (gBBLock) {
        if (gBBJsDumped < 2 && n > 100000) {
            doDump = ++gBBJsDumped;
        }
    }
    if (doDump) {
        @try {
            NSString *dir = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"];
            NSString *fn = [NSString stringWithFormat:@"bb_captured_game_%d.js", doDump];
            NSString *path = [dir stringByAppendingPathComponent:fn];
            NSData *d = [NSData dataWithBytes:p length:n];
            BOOL ok = [d writeToFile:path atomically:YES];
            BBLog(@"★ JS 已落盘 -> %@ (%d) ok=%d", fn, doDump, ok);
        } @catch (NSException *e) { }
    }
}

// ---------------- hook 回调公共逻辑 ----------------
static void BBOnRead(NSString *tag, id path, id r) {
    BBCnt(tag);
    @try {
        NSString *p = [path isKindOfClass:[NSString class]] ? (NSString *)path : @"";
        NSUInteger rlen = 0;
        const uint8_t *rb = NULL;
        NSUInteger rn = 0;
        if (BBGetBytes(r, &rb, &rn)) { rlen = rn; BBMaybeCaptureJS(tag, rb, rn); }
        BOOL interesting = ([p rangeOfString:@"game" options:NSCaseInsensitiveSearch].location != NSNotFound ||
                            [p rangeOfString:@".js" options:NSCaseInsensitiveSearch].location != NSNotFound ||
                            [p rangeOfString:@"subpackage" options:NSCaseInsensitiveSearch].location != NSNotFound);
        if (interesting) {
            @synchronized (gBBLock) {
                gBBLastRd = [NSString stringWithFormat:@"%@ %@(%lu)", tag, p.lastPathComponent, (unsigned long)rlen];
            }
            if (BBCntGet(tag) <= 24) {
                BBLog(@"[%@] %@ len=%lu cls=%@", tag, p, (unsigned long)rlen, NSStringFromClass([r class]));
            }
        }
    } @catch (NSException *e) { }
}

static void BBOnReadAsync(NSString *tag, id path) {
    BBCnt(tag);
    @try {
        NSString *p = [path isKindOfClass:[NSString class]] ? (NSString *)path : @"";
        BOOL interesting = ([p rangeOfString:@"game" options:NSCaseInsensitiveSearch].location != NSNotFound ||
                            [p rangeOfString:@".js" options:NSCaseInsensitiveSearch].location != NSNotFound ||
                            [p rangeOfString:@"subpackage" options:NSCaseInsensitiveSearch].location != NSNotFound);
        if (interesting) {
            @synchronized (gBBLock) {
                gBBLastRd = [NSString stringWithFormat:@"%@ %@", tag, p.lastPathComponent];
            }
            if (BBCntGet(tag) <= 24) BBLog(@"[%@] %@", tag, p);
        }
    } @catch (NSException *e) { }
}

static void BBOnDataResult(NSString *tag, id r) {
    BBCnt(tag);
    @try {
        const uint8_t *rb = NULL;
        NSUInteger rn = 0;
        if (BBGetBytes(r, &rb, &rn)) {
            if (BBCntGet(tag) <= 6) BBLog(@"[%@] data len=%lu cls=%@", tag, (unsigned long)rn, NSStringFromClass([r class]));
            BBMaybeCaptureJS(tag, rb, rn);
        }
    } @catch (NSException *e) { }
}

static void BBOnScript(NSString *tag, id a, id b) {
    BBCnt(tag);
    @try {
        BOOL hit = NO;
        const uint8_t *p = NULL;
        NSUInteger n = 0;
        if (BBGetBytes(a, &p, &n)) {
            if (BBDataHasJS(p, n)) { hit = YES; BBMaybeCaptureJS([tag stringByAppendingString:@":src"], p, n); }
        }
        if (BBGetBytes(b, &p, &n)) {
            if (BBDataHasJS(p, n)) { hit = YES; BBMaybeCaptureJS([tag stringByAppendingString:@":file"], p, n); }
        }
        int c = BBCntGet(tag);
        if (hit || c <= 3) {
            NSUInteger la = 0, lb = 0;
            const uint8_t *tp = NULL;
            if (BBGetBytes(a, &tp, &la)) { } else if ([a isKindOfClass:[NSString class]]) la = [(NSString *)a length];
            if (BBGetBytes(b, &tp, &lb)) { } else if ([b isKindOfClass:[NSString class]]) lb = [(NSString *)b length];
            BBLog(@"[%@] n=%d a=%@(%lu) b=%@(%lu) hit=%d", tag, c,
                  NSStringFromClass([a class]), (unsigned long)la,
                  NSStringFromClass([b class]), (unsigned long)lb, hit);
        }
    } @catch (NSException *e) { }
}

// ---------------- 各类 hooks（全部纯透传） ----------------
static BOOL BBHookOne(const char *clsName, const char *selName, IMP hook, void **origOut, NSString *tag) {
    if (*origOut != NULL) return YES;
    Class c = objc_getClass(clsName);
    if (!c) return NO;
    Method m = class_getInstanceMethod(c, sel_registerName(selName));
    if (!m) return NO;
    *origOut = (void *)method_setImplementation(m, hook);
    gBBHookOK++;
    return YES;
}

// 通用读文件器（sync + 2 个 async）
#define BB_READER(NAME, TAG) \
static id (*gO_##NAME##_rd)(id, SEL, id, NSError **) = NULL; \
static void (*gO_##NAME##_aL)(id, SEL, id, id, id) = NULL; \
static void (*gO_##NAME##_adL)(id, SEL, id, BOOL, id, id) = NULL; \
static id BBH_##NAME##_rd(id self, SEL _cmd, id path, NSError **err) { \
    id r = gO_##NAME##_rd ? gO_##NAME##_rd(self, _cmd, path, err) : nil; \
    @try { BBOnRead([NSString stringWithFormat:@"%@.rd", @TAG], path, r); } @catch (NSException *e) { } \
    return r; \
} \
static void BBH_##NAME##_aL(id self, SEL _cmd, id path, id q, id blk) { \
    if (gO_##NAME##_aL) gO_##NAME##_aL(self, _cmd, path, q, blk); \
    @try { BBOnReadAsync([NSString stringWithFormat:@"%@.aL", @TAG], path); } @catch (NSException *e) { } \
} \
static void BBH_##NAME##_adL(id self, SEL _cmd, id path, BOOL sync, id q, id blk) { \
    if (gO_##NAME##_adL) gO_##NAME##_adL(self, _cmd, path, sync, q, blk); \
    @try { BBOnReadAsync([NSString stringWithFormat:@"%@.adL", @TAG], path); } @catch (NSException *e) { } \
} \
static void BBInstallReader_##NAME(void) { \
    BBHookOne(#NAME, "readDataWithFilePath:error:", (IMP)BBH_##NAME##_rd, (void **)&gO_##NAME##_rd, nil); \
    BBHookOne(#NAME, "readDataWithFilePath:dispatchQueue:completion:", (IMP)BBH_##NAME##_aL, (void **)&gO_##NAME##_aL, nil); \
    BBHookOne(#NAME, "readDataWithFilePath:syncIfDownloaded:dispatchQueue:completion:", (IMP)BBH_##NAME##_adL, (void **)&gO_##NAME##_adL, nil); \
}

BB_READER(BDPODRXLoader, "L")
BB_READER(BDPODRXFileHandle, "H")
BB_READER(BDPSingleODRXFileHandle, "S")
BB_READER(BDPODRFileHandle, "O")
BB_READER(BDPNativeAppPluginLoader, "N")
BB_READER(BDPDynamicPluginLoader, "D")
BB_READER(BDPExceptionLoader, "E")
BB_READER(BDPPushDebugFileHandle, "P")

// getDataWithFilePath:offset:size:error:（BDPODRXLoader）
static id (*gO_Lgd)(id, SEL, id, unsigned long long, unsigned long long, NSError **) = NULL;
static id BBH_Lgd(id self, SEL _cmd, id path, unsigned long long off, unsigned long long size, NSError **err) {
    id r = gO_Lgd ? gO_Lgd(self, _cmd, path, off, size, err) : nil;
    @try { BBOnRead(@"L.gd", path, r); } @catch (NSException *e) { }
    return r;
}

// 解密器：BDPPkgFileDecrypter
static id (*gO_dec)(id, SEL, id, id) = NULL;
static id BBH_dec(id self, SEL _cmd, id name, id data) {
    id r = gO_dec ? gO_dec(self, _cmd, name, data) : nil;
    @try {
        BBOnDataResult(@"dec", r);
        if (BBCntGet(@"dec") <= 6) {
            NSString *n = [name isKindOfClass:[NSString class]] ? (NSString *)name : @"";
            BBLog(@"[dec] name=%@ in=%lu out=%lu", n,
                  (unsigned long)([data isKindOfClass:[NSData class]] ? [(NSData *)data length] : 0),
                  (unsigned long)([r isKindOfClass:[NSData class]] ? [(NSData *)r length] : 0));
        }
    } @catch (NSException *e) { }
    return r;
}

static void (*gO_decM)(id, SEL, id, NSRange) = NULL;
static void BBH_decM(id self, SEL _cmd, id buf, NSRange rng) {
    if (gO_decM) gO_decM(self, _cmd, buf, rng);
    @try {
        BBCnt(@"decM");
        const uint8_t *p = NULL;
        NSUInteger n = 0;
        if (BBGetBytes(buf, &p, &n)) {
            if (BBCntGet(@"decM") <= 6) {
                BBLog(@"[decM] len=%lu r=%lu,%lu cls=%@", (unsigned long)n,
                      (unsigned long)rng.location, (unsigned long)rng.length, NSStringFromClass([buf class]));
            }
            BBMaybeCaptureJS(@"decM", p, n);
        }
    } @catch (NSException *e) { }
}

// 解密器：BDPSTTPKGDecrypter
static id (*gO_sttpkgDec)(id, SEL, id) = NULL;
static id BBH_sttpkgDec(id self, SEL _cmd, id data) {
    id r = gO_sttpkgDec ? gO_sttpkgDec(self, _cmd, data) : nil;
    @try { BBOnDataResult(@"sttpkg.dec", r); } @catch (NSException *e) { }
    return r;
}
static id (*gO_sttpkgHdr)(id, SEL, id) = NULL;
static id BBH_sttpkgHdr(id self, SEL _cmd, id data) {
    id r = gO_sttpkgHdr ? gO_sttpkgHdr(self, _cmd, data) : nil;
    @try { BBOnDataResult(@"sttpkg.hdr", r); } @catch (NSException *e) { }
    return r;
}

// JS 运行时：BDPRuntime
static void (*gO_rtLoad)(id, SEL, id, id, id) = NULL;
static void BBH_rtLoad(id self, SEL _cmd, id script, id fileSource, id completion) {
    @try { BBOnScript(@"rt.load", script, fileSource); } @catch (NSException *e) { }
    if (gO_rtLoad) gO_rtLoad(self, _cmd, script, fileSource, completion);
}
static void (*gO_rtTryLoad)(id, SEL, id, id, id) = NULL;
static void BBH_rtTryLoad(id self, SEL _cmd, id script, id fileSource, id completion) {
    @try { BBOnScript(@"rt.tryLoad", script, fileSource); } @catch (NSException *e) { }
    if (gO_rtTryLoad) gO_rtTryLoad(self, _cmd, script, fileSource, completion);
}
static void (*gO_rtEval)(id, SEL, id, id) = NULL;
static void BBH_rtEval(id self, SEL _cmd, id script, id completion) {
    @try { BBOnScript(@"rt.eval", script, nil); } @catch (NSException *e) { }
    if (gO_rtEval) gO_rtEval(self, _cmd, script, completion);
}

// BDPJCContext / BDPQJContext evaluateScript:withSourceURL:
static id (*gO_jcEval)(id, SEL, id, id) = NULL;
static id BBH_jcEval(id self, SEL _cmd, id script, id url) {
    id r = gO_jcEval ? gO_jcEval(self, _cmd, script, url) : nil;
    @try { BBOnScript(@"jc.eval", script, nil); } @catch (NSException *e) { }
    return r;
}
static id (*gO_qjEval)(id, SEL, id, id) = NULL;
static id BBH_qjEval(id self, SEL _cmd, id script, id url) {
    id r = gO_qjEval ? gO_qjEval(self, _cmd, script, url) : nil;
    @try { BBOnScript(@"qj.eval", script, nil); } @catch (NSException *e) { }
    return r;
}

// BDPWKGamePage evaluateScript:completion:
static void (*gO_wkEval)(id, SEL, id, id) = NULL;
static void BBH_wkEval(id self, SEL _cmd, id script, id completion) {
    @try { BBOnScript(@"wk.eval", script, nil); } @catch (NSException *e) { }
    if (gO_wkEval) gO_wkEval(self, _cmd, script, completion);
}

// BusinessEngine evaluateScript:pageID:dest:completion:
#define BB_ENGINE(NAME, TAG) \
static void (*gO_##NAME##_eval)(id, SEL, id, long long, unsigned long long, id) = NULL; \
static void BBH_##NAME##_eval(id self, SEL _cmd, id script, long long pageID, unsigned long long dest, id completion) { \
    @try { BBOnScript([NSString stringWithFormat:@"%@.eval", @TAG], script, nil); } @catch (NSException *e) { } \
    if (gO_##NAME##_eval) gO_##NAME##_eval(self, _cmd, script, pageID, dest, completion); \
}

BB_ENGINE(BDPNativeGameBusinessEngine, "engN")
BB_ENGINE(BDPWKGameBusinessEngine, "engW")
BB_ENGINE(BDPStarkBusinessEngine, "engS")
BB_ENGINE(BDPInteractGameBusinessEngine, "engI")
BB_ENGINE(BDPAnnieAppBusinessEngine, "engA")

static void BBInstallHooksOnce(void) {
    @synchronized (gBBLock) {
        BBInstallReader_BDPODRXLoader();
        BBInstallReader_BDPODRXFileHandle();
        BBInstallReader_BDPSingleODRXFileHandle();
        BBInstallReader_BDPODRFileHandle();
        BBInstallReader_BDPNativeAppPluginLoader();
        BBInstallReader_BDPDynamicPluginLoader();
        BBInstallReader_BDPExceptionLoader();
        BBInstallReader_BDPPushDebugFileHandle();
        BBHookOne("BDPODRXLoader", "getDataWithFilePath:offset:size:error:", (IMP)BBH_Lgd, (void **)&gO_Lgd, nil);
        BBHookOne("BDPPkgFileDecrypter", "decryptFileWithName:data:", (IMP)BBH_dec, (void **)&gO_dec, nil);
        BBHookOne("BDPPkgFileDecrypter", "decryptedMutableData:inRange:", (IMP)BBH_decM, (void **)&gO_decM, nil);
        BBHookOne("BDPSTTPKGDecrypter", "decrypt:", (IMP)BBH_sttpkgDec, (void **)&gO_sttpkgDec, nil);
        BBHookOne("BDPSTTPKGDecrypter", "headerParse:", (IMP)BBH_sttpkgHdr, (void **)&gO_sttpkgHdr, nil);
        BBHookOne("BDPRuntime", "loadScript:withFileSource:completion:", (IMP)BBH_rtLoad, (void **)&gO_rtLoad, nil);
        BBHookOne("BDPRuntime", "tryLoadScript:withFileSource:completion:", (IMP)BBH_rtTryLoad, (void **)&gO_rtTryLoad, nil);
        BBHookOne("BDPRuntime", "evaluateScript:completion:", (IMP)BBH_rtEval, (void **)&gO_rtEval, nil);
        BBHookOne("BDPJCContext", "evaluateScript:withSourceURL:", (IMP)BBH_jcEval, (void **)&gO_jcEval, nil);
        BBHookOne("BDPQJContext", "evaluateScript:withSourceURL:", (IMP)BBH_qjEval, (void **)&gO_qjEval, nil);
        BBHookOne("BDPWKGamePage", "evaluateScript:completion:", (IMP)BBH_wkEval, (void **)&gO_wkEval, nil);
        BBHookOne("BDPNativeGameBusinessEngine", "evaluateScript:pageID:dest:completion:", (IMP)BBH_BDPNativeGameBusinessEngine_eval, (void **)&gO_BDPNativeGameBusinessEngine_eval, nil);
        BBHookOne("BDPWKGameBusinessEngine", "evaluateScript:pageID:dest:completion:", (IMP)BBH_BDPWKGameBusinessEngine_eval, (void **)&gO_BDPWKGameBusinessEngine_eval, nil);
        BBHookOne("BDPStarkBusinessEngine", "evaluateScript:pageID:dest:completion:", (IMP)BBH_BDPStarkBusinessEngine_eval, (void **)&gO_BDPStarkBusinessEngine_eval, nil);
        BBHookOne("BDPInteractGameBusinessEngine", "evaluateScript:pageID:dest:completion:", (IMP)BBH_BDPInteractGameBusinessEngine_eval, (void **)&gO_BDPInteractGameBusinessEngine_eval, nil);
        BBHookOne("BDPAnnieAppBusinessEngine", "evaluateScript:pageID:dest:completion:", (IMP)BBH_BDPAnnieAppBusinessEngine_eval, (void **)&gO_BDPAnnieAppBusinessEngine_eval, nil);
    }
}

// ---------------- 状态汇总 ----------------
static NSString *BBSnap(void) {
    @synchronized (gBBLock) {
        NSMutableString *s = [NSMutableString stringWithFormat:@"[stat] up=%ld hooks=%d", (long)(time(NULL) - gBBCtorTime), gBBHookOK];
        @synchronized (gBBCnt) {
            NSArray *keys = [gBBCnt.allKeys sortedArrayUsingSelector:@selector(compare:)];
            for (NSString *k in keys) {
                int v = [gBBCnt[k] intValue];
                if (v > 0) [s appendFormat:@" %@=%d", k, v];
            }
        }
        [s appendFormat:@" | jsSeen=%d js=%@ rd=%@", gBBJsSeen, gBBLastJs, gBBLastRd];
        return s;
    }
}

static void BBTick(int n) {
    if (n <= 0) return;
    @try { BBLog(@"%@", BBSnap()); } @catch (NSException *e) { }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)), dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_LOW, 0), ^{
        BBTick(n - 1);
    });
}

__attribute__((constructor)) static void BBInit(void) {
    @autoreleasepool {
        gBBCtorTime = time(NULL);
        gBBLock = [[NSRecursiveLock alloc] init];
        gBBCnt = [NSMutableDictionary dictionary];
        gBBRecent = [NSMutableArray array];
        gBBSnipDone = [NSMutableSet set];
        NSFileManager *fm = [NSFileManager defaultManager];
        NSString *docs = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"];
        [fm createDirectoryAtPath:docs withIntermediateDirectories:YES attributes:nil error:nil];
        gBBLogPath = [docs stringByAppendingPathComponent:@"banbypass.log"];
        NSString *crashLog = [docs stringByAppendingPathComponent:@"banbypass_crash.log"];
        strncpy(gBBCrashPath, crashLog.UTF8String ?: "", sizeof(gBBCrashPath) - 1);
        BBInstallCrashHandler();
        NSBundle *b = [NSBundle mainBundle];
        BBLog(@"==== BanBypass v26 (observe-only) loaded: pid=%d bundle=%@ ver=%@/%@ ====",
              getpid(), b.bundleIdentifier,
              [b objectForInfoDictionaryKey:@"CFBundleShortVersionString"],
              [b objectForInfoDictionaryKey:@"CFBundleVersion"]);
        BBInstallHooksOnce();
        // 兜底：0.5s / 1.5s 后再补一次（类若延迟加载）
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            BBInstallHooksOnce();
            int n = 0;
            @synchronized (gBBCnt) { for (NSNumber *v in gBBCnt.allValues) n += v.intValue; }
            int ok = 0;
            @synchronized (gBBLock) { ok = gBBHookOK; }
            BBLog(@"hooks installed=%d (0.5s retry)", ok);
        });
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)), dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_LOW, 0), ^{
            BBTick(150);
        });
    }
}
