// BanBypass.m v25 — 《守了个桥》(appid tt818df7301e82d58b02) 封禁弹窗屏蔽（iOS 注入版）
//
// 历史：
//   v21 只做沙盒磁盘扫描替换（真机未生效）；
//   v22 加 hook + 扫描，真机仍弹窗；
//   v23 加诊断浮层，真机定位到：dylib 已加载、9 个 hook 全 OK、沙盒无 .pkg；但一进游戏整个 App 闪退；
//   v24 修正 gmssbo6q 定位 + block 签名判断，但真机点开游戏仍闪退。
//
// v25 目标：先保证「绝不闪退」，同时继续屏蔽弹窗：
//   1) 彻底去掉通用启发式 JS 改写（v23/v24 的括号配对/全局字符串替换可能把 iOS 真实 JS 改出语法错误 → 宿主崩溃）：
//      - gmssbo6q 只接受「简单函数体」：定义形如 gmssbo6q=function(...){简单体}，且体内不含引号/模板/注释才改写；
//        函数体整体等长替换为 "return;" + 空格。任何可疑情况跳过改写，并把实际源码片段写入日志。
//      - "openid_ban" 只替换处于比较表达式里的字面量（后面是 != / ==，或前面是 == / !=），等长替换为 !0/*bbbbbb*/。
//   2) 异步读取的 completion block 只在「返回 void、全部参数都是对象、参数 1~3 个」时才用对应参数个数的强类型 wrapper 包装；
//      其他情况原样透传，不包装。避免 v23 那种乱包 block 导致崩溃。
//   3) 同步 hook 返回的数据改为 NSMutableData（原实现返回不可变 copy，若下游按可变数据使用可能崩）。
//   4) 新增崩溃捕获：SIGSEGV/SIGABRT/SIGBUS/SIGILL/SIGTRAP + 未捕获 NSError 异常，把调用栈（镜像+偏移）写到
//      Documents/banbypass_crash.log；方便直接定位崩溃点。
//   5) 首次见到含 gmssbo6q / "openid_ban" 的 JS 数据时，把相关上下文片段写日志（Documents/banbypass.log）。
// 不联网、不动服务器、不改存档。

#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonDigest.h>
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

#define BB_APPID      @"tt818df7301e82d58b02"
#define BB_ORIG_MD5   @"b8a46180db299ab2600d77aa5ba05fe2"
#define BB_PATCH_MD5  @"60311d48ff3b421de7f1b29bc32a12b7"
#define BB_ORIG_SIZE  10481328UL
#define BB_JS_SIZE    8943568UL

static NSRecursiveLock *gBBLock = nil;
static NSString *gBBLogPath = nil;
static NSString *gBBBackupPath = nil;
static NSData *gBBPatched = nil;
static NSMutableArray<NSString *> *gBBDirs = nil;
static NSMutableSet<NSString *> *gBBLoggedPkg = nil;
static NSMutableArray<NSString *> *gBBRecent = nil;
static NSMutableArray<NSString *> *gBBPkgList = nil;
static NSMutableDictionary<NSString *, NSString *> *gBBHookStat = nil;
static NSMutableDictionary<NSString *, NSNumber *> *gBBCnt = nil;
static NSString *gBBLastDec = @"-";
static NSString *gBBLastRead = @"-";
static NSString *gBBLastBig = @"-";
static NSString *gBBLastSig = @"-";
static NSString *gBBLastDecM = @"-";
static NSString *gBBLastPatch = @"-";
static int gBBReplaced = 0, gBBReplFail = 0, gBBMemPatch = 0, gBBHookOK = 0;
static int gBBDecN = 0, gBBReadN = 0, gBBFoundPkg = 0;
static int gBBGmSkip = 0, gBBOpSkip = 0;
static time_t gBBCtorTime = 0;
static UIWindow *gBBWin = nil;
static UILabel *gBBLabel = nil;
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

static void BBSetHook(NSString *tag, NSString *st) {
    @synchronized (gBBHookStat) { gBBHookStat[tag] = st; }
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
    return p >= 0x10000 && (p & 7) == 0;
}

static NSString *BBMD5Hex(NSData *d) {
    unsigned char out[CC_MD5_DIGEST_LENGTH];
    CC_MD5(d.bytes, (CC_LONG)d.length, out);
    NSMutableString *s = [NSMutableString stringWithCapacity:32];
    for (int i = 0; i < CC_MD5_DIGEST_LENGTH; i++) [s appendFormat:@"%02x", out[i]];
    return s;
}

// ---------------- JS 严格等长补丁 ----------------
static NSString *BBSanitize(const uint8_t *p, NSUInteger len) {
    if (len > 220) len = 220;
    char tmp[224];
    for (NSUInteger i = 0; i < len; i++) {
        uint8_t c = p[i];
        tmp[i] = (c >= 32 && c < 127) ? (char)c : ' ';
    }
    tmp[len] = 0;
    return [NSString stringWithUTF8String:tmp];
}

// 只做一次：把 gmssbo6q / "openid_ban" 的实际上下文写日志，便于按 iOS 真实 JS 适配
static void BBLogSnipsOnce(const uint8_t *p, NSUInteger n) {
    static int done = 0;
    @synchronized (gBBLock) {
        if (done) return;
        done = 1;
    }
    const char *gm = "gmssbo6q";
    const char *op = "\"openid_ban\"";
    NSUInteger gcnt = 0, ocnt = 0;
    for (NSUInteger i = 0; i + 8 <= n; i++) {
        if (p[i] == 'g' && memcmp(p + i, gm, 8) == 0) {
            gcnt++;
            if (gcnt <= 4) {
                NSUInteger st = i > 100 ? i - 100 : 0;
                NSUInteger en = i + 160;
                if (en > n) en = n;
                BBLog(@"[snip gmssbo6q#%lu @%lu] %@", (unsigned long)gcnt, (unsigned long)i,
                      BBSanitize(p + st, en - st));
            }
            i += 7;
        }
    }
    for (NSUInteger i = 0; i + 12 <= n; i++) {
        if (p[i] == '"' && memcmp(p + i, op, 12) == 0) {
            ocnt++;
            if (ocnt <= 2) {
                NSUInteger st = i > 100 ? i - 100 : 0;
                NSUInteger en = i + 140;
                if (en > n) en = n;
                BBLog(@"[snip openid_ban#%lu @%lu] %@", (unsigned long)ocnt, (unsigned long)i,
                      BBSanitize(p + st, en - st));
            }
            i += 11;
        }
    }
    BBLog(@"[snip] total gmssbo6q=%lu openid_ban=%lu", (unsigned long)gcnt, (unsigned long)ocnt);
}

// 找 gmssbo6q 的定义并验证函数体是「简单体」：不含引号、模板、注释。
// 成功返回 '{' 下标并写出匹配的 '}' 下标；失败返回 -1。
static NSInteger BBSafeGmDef(const uint8_t *p, NSUInteger n, NSUInteger *outClose) {
    const char *needle = "gmssbo6q";
    for (NSUInteger i = 0; i + 16 < n; i++) {
        if (p[i] != 'g') continue;
        if (memcmp(p + i, needle, 8) != 0) continue;
        NSUInteger j = i + 8;
        while (j < n && (p[j] == ' ' || p[j] == '\t' || p[j] == '\n' || p[j] == '\r')) j++;
        if (j < n && (p[j] == '=' || p[j] == ':')) j++;
        else continue;
        while (j < n && (p[j] == ' ' || p[j] == '\t')) j++;
        if (j + 8 >= n || memcmp(p + j, "function", 8) != 0) continue;
        j += 8;
        while (j < n && (p[j] == ' ' || p[j] == '\t')) j++;
        if (j >= n || p[j] != '(') continue;
        NSUInteger k = j + 1;
        while (k < n && k < j + 80 && p[k] != ')') {
            uint8_t c = p[k];
            if (!(isalnum(c) || c == '_' || c == '$' || c == ',' || c == ' ')) break;
            k++;
        }
        if (k >= n || p[k] != ')') continue;
        k++;
        while (k < n && (p[k] == ' ' || p[k] == '\t' || p[k] == '\n' || p[k] == '\r')) k++;
        if (k >= n || p[k] != '{') continue;
        NSUInteger open = k;
        int depth = 0;
        NSUInteger lim = open + 2048;
        if (lim > n) lim = n;
        BOOL safe = YES, found = NO;
        NSUInteger close = 0;
        for (NSUInteger x = open; x < lim; x++) {
            uint8_t c = p[x];
            if (c == '"' || c == '\'' || c == '`') { safe = NO; break; }
            if (c == '/' && x + 1 < lim && (p[x + 1] == '/' || p[x + 1] == '*')) { safe = NO; break; }
            if (c == '{') depth++;
            else if (c == '}') {
                depth--;
                if (depth == 0) { close = x; found = YES; break; }
            }
        }
        if (!safe || !found) {
            gBBGmSkip++;
            NSUInteger st = i > 60 ? i - 60 : 0;
            NSUInteger en = i + 200;
            if (en > n) en = n;
            @synchronized (gBBLock) {
                gBBLastPatch = [NSString stringWithFormat:@"gm skip(safe=%d found=%d) %@", safe, found, BBSanitize(p + st, en - st)];
            }
            BBLog(@"[gm] 定义体非简单体，跳过改写: %@", BBSanitize(p + st, en - st));
            continue;
        }
        if (outClose) *outClose = close;
        return (NSInteger)open;
    }
    return -1;
}

// 只替换处于比较表达式里的 "openid_ban"，等长改成 !0/*bbbbbb*/
static BOOL BBReplaceOpenidBan(NSMutableData *md) {
    uint8_t *q = (uint8_t *)md.mutableBytes;
    NSUInteger n = md.length;
    BOOL any = NO;
    for (NSUInteger i = 0; i + 12 <= n; i++) {
        if (q[i] != '"') continue;
        if (memcmp(q + i, "\"openid_ban\"", 12) != 0) continue;
        NSUInteger j = i + 12;
        while (j < n && (q[j] == ' ' || q[j] == '\t')) j++;
        BOOL cmpAfter = (j < n && (q[j] == '!' || q[j] == '='));
        BOOL cmpBefore = NO;
        if (i >= 2) {
            if ((q[i - 2] == '=' && q[i - 1] == '=') || (q[i - 2] == '=' && q[i - 1] == '!') ||
                (q[i - 2] == '!' && q[i - 1] == '=')) cmpBefore = YES;
        }
        if (!cmpAfter && !cmpBefore) { gBBOpSkip++; continue; }
        memcpy(q + i, "!0/*bbbbbb*/", 12);
        any = YES;
        i += 11;
    }
    return any;
}

// 对 JS 明文做严格等长补丁；返回新的 NSMutableData（有改动）或 nil。
static NSData *BBPatchJSData(id dataObj, int *didGmOut, int *didOpOut) {
    if (didGmOut) *didGmOut = 0;
    if (didOpOut) *didOpOut = 0;
    if (!BBObjOK(dataObj)) return nil;
    if (![dataObj isKindOfClass:[NSData class]]) return nil;
    NSData *in = (NSData *)dataObj;
    NSUInteger n = in.length;
    if (n < 200 || n > 40 * 1024 * 1024) return nil;
    const uint8_t *p = in.bytes;
    BOOL hasGm = BBMemmem(p, n, "gmssbo6q", 8) != NULL;
    BOOL hasOp = BBMemmem(p, n, "\"openid_ban\"", 12) != NULL;
    if (!hasGm && !hasOp) return nil;

    BBLogSnipsOnce(p, n);

    NSMutableData *md = [in mutableCopy];
    BOOL didGm = NO, didOp = NO;

    if (hasGm) {
        NSUInteger close = 0;
        NSInteger open = BBSafeGmDef((const uint8_t *)md.bytes, md.length, &close);
        if (open >= 0 && close != NSNotFound && close > (NSUInteger)open + 1) {
            NSUInteger inner = close - (NSUInteger)open - 1;
            if (inner >= 7) {
                uint8_t *q = (uint8_t *)md.mutableBytes;
                memcpy(q + (NSUInteger)open + 1, "return;", 7);
                memset(q + (NSUInteger)open + 8, ' ', inner - 7);
                didGm = YES;
            }
        }
    }
    if (hasOp) didOp = BBReplaceOpenidBan(md);
    if (!didGm && !didOp) return nil;

    if (didGmOut) *didGmOut = didGm;
    if (didOpOut) *didOpOut = didOp;
    gBBMemPatch++;
    @synchronized (gBBLock) {
        gBBLastPatch = [NSString stringWithFormat:@"gm=%d op=%d n=%lu", didGm, didOp, (unsigned long)n];
    }
    if (gBBMemPatch <= 6) {
        BBLog(@"★ 内存补丁 JS 成功 (gmssbo6q=%d openid_ban=%d len=%lu)", didGm, didOp, (unsigned long)n);
    }
    return md;
}

static BOOL BBWriteInPlace(NSString *path, NSData *data) {
    NSFileHandle *fh = [NSFileHandle fileHandleForUpdatingAtPath:path];
    if (!fh) return NO;
    BOOL ok = NO;
    @try {
        [fh seekToFileOffset:0];
        [fh writeData:data];
        [fh truncateFileAtOffset:data.length];
        ok = YES;
    } @catch (NSException *e) {
        BBLog(@"write fail %@: %@", path.lastPathComponent, e.reason);
    }
    [fh closeFile];
    return ok;
}

// ---------------- block 签名解析 ----------------
struct BBBlockDes {
    unsigned long reserved;
    unsigned long size;
    void (*copy)(void *, const void *);
    void (*dispose)(const void *);
    const char *signature;
};
struct BBBlockLayout {
    void *isa;
    int flags;
    int reserved;
    void *invoke;
    struct BBBlockDes *descriptor;
};

static NSString *BBBlockSignature(id blk) {
    if (!BBObjOK(blk)) return nil;
    @try {
        struct BBBlockLayout *b = (struct BBBlockLayout *)(__bridge void *)blk;
        if (!b->descriptor) return nil;
        if (!(b->flags & (1 << 30))) return nil;
        const char *s = b->descriptor->signature;
        if (!s) return nil;
        return [NSString stringWithUTF8String:s];
    } @catch (NSException *e) { }
    return nil;
}

// 仅当：返回 void、self 为 @?、全部参数都是对象、参数个数 1~3 时返回 YES 并写出参数个数
static BOOL BBSigAllObjectArgs(NSString *sig, int *outArgc) {
    if (!sig) return NO;
    const char *s = sig.UTF8String;
    size_t len = strlen(s), i = 0;
    while (i < len && strchr("rnNoORV", s[i])) i++;
    if (i >= len || s[i] != 'v') return NO;
    i++;
    while (i < len && isdigit((unsigned char)s[i])) i++;
    if (i + 1 >= len || s[i] != '@' || s[i + 1] != '?') return NO;
    i += 2;
    while (i < len && isdigit((unsigned char)s[i])) i++;
    int n = 0;
    while (i < len) {
        while (i < len && isdigit((unsigned char)s[i])) i++;
        if (i >= len) break;
        if (s[i] != '@') return NO;
        i++;
        if (i < len && s[i] == '"') {
            i++;
            while (i < len && s[i] != '"') i++;
            if (i < len) i++;
        }
        n++;
        if (n > 3) return NO;
    }
    if (n < 1) return NO;
    if (outArgc) *outArgc = n;
    return YES;
}

// 只对「全部参数都是对象」的 completion block 做对应参数个数的强类型包装
static id BBWrapCompletionTyped(id orig, int argc) {
    if (!orig) return orig;
    if (argc == 1) {
        void (^w)(id) = ^(id a) {
            id aa = a;
            @try {
                NSData *p = BBPatchJSData(a, NULL, NULL);
                if (p) aa = p;
            } @catch (NSException *e) { }
            ((void (^)(id))orig)(aa);
        };
        return [w copy];
    }
    if (argc == 2) {
        void (^w)(id, id) = ^(id a, id b) {
            id aa = a, bb = b;
            @try {
                NSData *p = BBPatchJSData(a, NULL, NULL);
                if (p) aa = p;
                else if ((p = BBPatchJSData(b, NULL, NULL))) bb = p;
            } @catch (NSException *e) { }
            ((void (^)(id, id))orig)(aa, bb);
        };
        return [w copy];
    }
    if (argc == 3) {
        void (^w)(id, id, id) = ^(id a, id b, id c) {
            id aa = a, bb = b, cc = c;
            @try {
                NSData *p = BBPatchJSData(a, NULL, NULL);
                if (p) aa = p;
                else if ((p = BBPatchJSData(b, NULL, NULL))) bb = p;
                else if ((p = BBPatchJSData(c, NULL, NULL))) cc = p;
            } @catch (NSException *e) { }
            ((void (^)(id, id, id))orig)(aa, bb, cc);
        };
        return [w copy];
    }
    return orig;
}

// ---------------- hooks ----------------
static id (*gO_dec)(id, SEL, id, id) = NULL;
static void (*gO_decM)(id, SEL, id, NSRange) = NULL;
static id (*gO_rdL)(id, SEL, id, NSError **) = NULL;
static id (*gO_gdL)(id, SEL, id, unsigned long long, unsigned long long, NSError **) = NULL;
static id (*gO_rdH)(id, SEL, id, NSError **) = NULL;
static void (*gO_aL)(id, SEL, id, id, id) = NULL;
static void (*gO_adL)(id, SEL, id, BOOL, id, id) = NULL;
static void (*gO_aH)(id, SEL, id, id, id) = NULL;
static void (*gO_adH)(id, SEL, id, BOOL, id, id) = NULL;
static void (*gO_arH)(id, SEL, id, id, BOOL, id, id) = NULL;

static void BBLogReadPath(id path, NSString *tag) {
    @try {
        NSString *p = [path isKindOfClass:[NSString class]] ? (NSString *)path : @"";
        if ([p rangeOfString:@"game"].location != NSNotFound || [p hasSuffix:@".js"]) {
            @synchronized (gBBLock) {
                gBBLastRead = [NSString stringWithFormat:@"%@ %@", tag, p.lastPathComponent];
            }
            BBLog(@"[%@] %@", tag, p);
        }
    } @catch (NSException *e) { }
}

// 异步读取：仅在签名安全时包装 block；否则原样透传
static id BBSafeWrapBlock(id blk, NSString *tag) {
    if (!blk) return blk;
    @try {
        NSString *sig = BBBlockSignature(blk);
        int argc = 0;
        BOOL ok = BBSigAllObjectArgs(sig, &argc);
        @synchronized (gBBLock) {
            gBBLastSig = [NSString stringWithFormat:@"%@ %@ ok=%d n=%d", tag, sig ?: @"nil", ok, argc];
        }
        if (ok) return BBWrapCompletionTyped(blk, argc);
    } @catch (NSException *e) { }
    return blk;
}

static id BBWrapAsyncCall(id self, SEL _cmd, id blk, NSString *tag,
                          uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, int shape) {
    id useBlk = blk;
    @try {
        useBlk = BBSafeWrapBlock(blk, tag);
    } @catch (NSException *e) {
        useBlk = blk;
    }
    id o1 = (__bridge id)(void *)a1;
    id o2 = (__bridge id)(void *)a2;
    id o3 = (__bridge id)(void *)a3;
    id o4 = (__bridge id)(void *)a4;
    if (shape == 0) { if (gO_aL) gO_aL(self, _cmd, o1, o2, useBlk); }
    else if (shape == 1) { if (gO_adL) gO_adL(self, _cmd, o1, (BOOL)a2, o3, useBlk); }
    else if (shape == 2) { if (gO_aH) gO_aH(self, _cmd, o1, o2, useBlk); }
    else if (shape == 3) { if (gO_adH) gO_adH(self, _cmd, o1, (BOOL)a2, o3, useBlk); }
    else if (shape == 4) { if (gO_arH) gO_arH(self, _cmd, o1, o2, (BOOL)a3, o4, useBlk); }
    return nil;
}

static id BBFinishRead(id r, id path, NSString *tag) {
    @try {
        gBBReadN++;
        NSString *p = [path isKindOfClass:[NSString class]] ? (NSString *)path : @"";
        NSUInteger rlen = [r isKindOfClass:[NSData class]] ? [(NSData *)r length] : 0;
        if ([p rangeOfString:@"game"].location != NSNotFound || [p hasSuffix:@".js"]) {
            @synchronized (gBBLock) {
                gBBLastRead = [NSString stringWithFormat:@"%@ %@(%lu)", tag, p.lastPathComponent, (unsigned long)rlen];
            }
            if (gBBReadN <= 200) BBLog(@"[%@] %@ len=%lu", tag, p, (unsigned long)rlen);
        }
        NSData *pd = BBPatchJSData(r, NULL, NULL);
        if (pd) {
            @synchronized (gBBLock) {
                gBBLastRead = [NSString stringWithFormat:@"%@ %@(PATCHED)", tag, p.lastPathComponent];
            }
            return pd;
        }
    } @catch (NSException *e) { }
    return r;
}

static id BBH_dec(id self, SEL _cmd, id name, id data) {
    id r = gO_dec ? gO_dec(self, _cmd, name, data) : nil;
    @try {
        BBCnt(@"dec");
        gBBDecN++;
        NSString *n = [name isKindOfClass:[NSString class]] ? (NSString *)name : @"";
        NSUInteger ilen = [data isKindOfClass:[NSData class]] ? [(NSData *)data length] : 0;
        NSUInteger olen = [r isKindOfClass:[NSData class]] ? [(NSData *)r length] : 0;
        if ([n rangeOfString:@"game"].location != NSNotFound || gBBDecN <= 4) {
            @synchronized (gBBLock) {
                gBBLastDec = [NSString stringWithFormat:@"%@ in=%lu out=%lu", n, (unsigned long)ilen, (unsigned long)olen];
            }
            BBLog(@"[dec] %@ in=%lu out=%lu", n, (unsigned long)ilen, (unsigned long)olen);
        }
        NSData *pd = BBPatchJSData(r, NULL, NULL);
        if (pd) return pd;
    } @catch (NSException *e) { }
    return r;
}

static void BBH_decM(id self, SEL _cmd, id buf, NSRange rng) {
    if (gO_decM) gO_decM(self, _cmd, buf, rng);
    @try {
        BBCnt(@"decM");
        if (!BBObjOK(buf)) return;
        if (![buf isKindOfClass:[NSData class]]) return;
        NSData *d = (NSData *)buf;
        BOOL hasGm = d.length >= 8 && BBMemmem(d.bytes, d.length, "gmssbo6q", 8) != NULL;
        BOOL hasOp = d.length >= 12 && BBMemmem(d.bytes, d.length, "\"openid_ban\"", 12) != NULL;
        if (!hasGm && !hasOp) {
            static int quiet = 0;
            if (++quiet % 25 == 1) {
                @synchronized (gBBLock) {
                    gBBLastDecM = [NSString stringWithFormat:@"len=%lu r=%lu,%lu gm=0 op=0",
                                   (unsigned long)d.length, (unsigned long)rng.location, (unsigned long)rng.length];
                }
            }
            return;
        }
        @synchronized (gBBLock) {
            gBBLastDecM = [NSString stringWithFormat:@"len=%lu r=%lu,%lu gm=%d op=%d",
                           (unsigned long)d.length, (unsigned long)rng.location, (unsigned long)rng.length, hasGm, hasOp];
        }
        BBLog(@"[decM] len=%lu range=%lu,%lu gm=%d op=%d", (unsigned long)d.length,
              (unsigned long)rng.location, (unsigned long)rng.length, hasGm, hasOp);
        if ([buf isKindOfClass:[NSMutableData class]]) {
            // 直接对可变缓冲区做严格等长补丁（不用整段 copy）
            NSMutableData *md = (NSMutableData *)buf;
            int didGm = 0, didOp = 0;
            if (hasGm) {
                NSUInteger close = 0;
                NSInteger open = BBSafeGmDef((const uint8_t *)md.bytes, md.length, &close);
                if (open >= 0 && close != NSNotFound && close > (NSUInteger)open + 1) {
                    NSUInteger inner = close - (NSUInteger)open - 1;
                    if (inner >= 7) {
                        uint8_t *q = (uint8_t *)md.mutableBytes;
                        memcpy(q + (NSUInteger)open + 1, "return;", 7);
                        memset(q + (NSUInteger)open + 8, ' ', inner - 7);
                        didGm = 1;
                    }
                }
            }
            if (hasOp) didOp = BBReplaceOpenidBan(md) ? 1 : 0;
            if (didGm || didOp) {
                gBBMemPatch++;
                @synchronized (gBBLock) {
                    gBBLastDecM = [NSString stringWithFormat:@"★ in-place gm=%d op=%d len=%lu",
                                   didGm, didOp, (unsigned long)md.length];
                    gBBLastPatch = [NSString stringWithFormat:@"decM gm=%d op=%d n=%lu", didGm, didOp, (unsigned long)md.length];
                }
                if (gBBMemPatch <= 6) BBLog(@"★ decM 就地等长补丁 gm=%d op=%d len=%lu", didGm, didOp, (unsigned long)md.length);
            }
        }
    } @catch (NSException *e) { }
}

static id BBH_rdL(id self, SEL _cmd, id path, NSError **err) {
    id r = gO_rdL ? gO_rdL(self, _cmd, path, err) : nil;
    return BBFinishRead(r, path, @"Lrd");
}

static id BBH_rdH(id self, SEL _cmd, id path, NSError **err) {
    id r = gO_rdH ? gO_rdH(self, _cmd, path, err) : nil;
    return BBFinishRead(r, path, @"Hrd");
}

static id BBH_gdL(id self, SEL _cmd, id path, unsigned long long off, unsigned long long size, NSError **err) {
    id r = gO_gdL ? gO_gdL(self, _cmd, path, off, size, err) : nil;
    return BBFinishRead(r, path, @"Lgd");
}

static void BBH_aL(id self, SEL _cmd, id path, id q, id blk) {
    BBCnt(@"Las"); BBLogReadPath(path, @"Las");
    BBWrapAsyncCall(self, _cmd, blk, @"Las", (uintptr_t)(__bridge void *)path, (uintptr_t)(__bridge void *)q, 0, 0, 0);
}
static void BBH_adL(id self, SEL _cmd, id path, BOOL sync, id q, id blk) {
    BBCnt(@"Lad"); BBLogReadPath(path, @"Lad");
    BBWrapAsyncCall(self, _cmd, blk, @"Lad", (uintptr_t)(__bridge void *)path, (uintptr_t)sync, (uintptr_t)(__bridge void *)q, 0, 1);
}
static void BBH_aH(id self, SEL _cmd, id path, id q, id blk) {
    BBCnt(@"Has"); BBLogReadPath(path, @"Has");
    BBWrapAsyncCall(self, _cmd, blk, @"Has", (uintptr_t)(__bridge void *)path, (uintptr_t)(__bridge void *)q, 0, 0, 2);
}
static void BBH_adH(id self, SEL _cmd, id path, BOOL sync, id q, id blk) {
    BBCnt(@"Had"); BBLogReadPath(path, @"Had");
    BBWrapAsyncCall(self, _cmd, blk, @"Had", (uintptr_t)(__bridge void *)path, (uintptr_t)sync, (uintptr_t)(__bridge void *)q, 0, 3);
}
static void BBH_arH(id self, SEL _cmd, id rpath, id pagePath, BOOL sync, id q, id blk) {
    BBCnt(@"Har"); BBLogReadPath(rpath, @"HarR"); BBLogReadPath(pagePath, @"HarP");
    BBWrapAsyncCall(self, _cmd, blk, @"Har", (uintptr_t)(__bridge void *)rpath, (uintptr_t)(__bridge void *)pagePath, (uintptr_t)sync, (uintptr_t)(__bridge void *)q, 4);
}

static BOOL BBHookOne(const char *clsName, const char *selName, IMP hook, void **origOut, const char *tag) {
    if (*origOut != NULL) return YES;
    Class c = objc_getClass(clsName);
    if (!c) { BBSetHook([NSString stringWithUTF8String:tag], @"noC"); return NO; }
    Method m = class_getInstanceMethod(c, sel_registerName(selName));
    if (!m) { BBSetHook([NSString stringWithUTF8String:tag], @"noM"); return NO; }
    *origOut = (void *)method_setImplementation(m, hook);
    gBBHookOK++;
    BBSetHook([NSString stringWithUTF8String:tag], @"OK");
    return YES;
}

static void BBInstallHooks(void) {
    @synchronized (gBBLock) {
        BBHookOne("BDPPkgFileDecrypter", "decryptFileWithName:data:", (IMP)BBH_dec, (void **)&gO_dec, "dec");
        BBHookOne("BDPPkgFileDecrypter", "decryptedMutableData:inRange:", (IMP)BBH_decM, (void **)&gO_decM, "decM");
        BBHookOne("BDPODRXLoader", "readDataWithFilePath:error:", (IMP)BBH_rdL, (void **)&gO_rdL, "Lrd");
        BBHookOne("BDPODRXLoader", "getDataWithFilePath:offset:size:error:", (IMP)BBH_gdL, (void **)&gO_gdL, "Lgd");
        BBHookOne("BDPODRXLoader", "readDataWithFilePath:dispatchQueue:completion:", (IMP)BBH_aL, (void **)&gO_aL, "Las");
        BBHookOne("BDPODRXLoader", "readDataWithFilePath:syncIfDownloaded:dispatchQueue:completion:", (IMP)BBH_adL, (void **)&gO_adL, "Lad");
        BBHookOne("BDPODRXFileHandle", "readDataWithFilePath:error:", (IMP)BBH_rdH, (void **)&gO_rdH, "Hrd");
        BBHookOne("BDPODRXFileHandle", "readDataWithFilePath:dispatchQueue:completion:", (IMP)BBH_aH, (void **)&gO_aH, "Has");
        BBHookOne("BDPODRXFileHandle", "readDataWithFilePath:syncIfDownloaded:dispatchQueue:completion:", (IMP)BBH_adH, (void **)&gO_adH, "Had");
        BBHookOne("BDPODRXFileHandle", "readDataWithRPath:pagePath:syncIfDownloaded:dispatchQueue:completion:", (IMP)BBH_arH, (void **)&gO_arH, "Har");
    }
}

// ---------------- 沙盒扫描 ----------------
static void BBAddPkgInfo(NSString *base, unsigned long long size) {
    @synchronized (gBBLock) {
        NSString *s = [NSString stringWithFormat:@"%@(%llu)", base, size];
        if (![gBBPkgList containsObject:s]) {
            [gBBPkgList addObject:s];
            while (gBBPkgList.count > 4) [gBBPkgList removeObjectAtIndex:0];
        }
    }
}

static void BBProcessFile(NSString *full) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSDictionary *attr = [fm attributesOfItemAtPath:full error:nil];
    if (!attr) return;
    if (![attr[NSFileType] isEqual:NSFileTypeRegular]) return;
    unsigned long long size = [attr fileSize];
    NSString *ext = full.pathExtension.lowercaseString;
    NSString *base = full.lastPathComponent;

    if ([ext isEqualToString:@"pkg"]) {
        if (size == BB_ORIG_SIZE && gBBPatched) {
            NSData *cur = [NSData dataWithContentsOfFile:full options:0 error:nil];
            if (!cur || cur.length != BB_ORIG_SIZE) return;
            NSString *m = BBMD5Hex(cur);
            if ([m isEqualToString:BB_PATCH_MD5]) return;
            if ([m isEqualToString:BB_ORIG_MD5]) {
                if (gBBBackupPath && ![fm fileExistsAtPath:gBBBackupPath]) {
                    if ([cur writeToFile:gBBBackupPath atomically:YES]) BBLog(@"原包已备份 -> %@", gBBBackupPath);
                }
                if (BBWriteInPlace(full, gBBPatched)) {
                    NSString *m2 = BBMD5Hex([NSData dataWithContentsOfFile:full]);
                    gBBReplaced++;
                    BBLog(@"★ 磁盘替换游戏包成功 -> %@ md5=%@ %@", full, m2,
                          [m2 isEqualToString:BB_PATCH_MD5] ? @"OK" : @"FAIL");
                } else {
                    gBBReplFail++;
                    BBLog(@"替换失败 %@", full);
                }
            } else {
                BBLog(@"pkg %@ md5=%@ 不认识，跳过", full, m);
            }
        } else if (size > 100000ULL) {
            gBBFoundPkg++;
            BBAddPkgInfo(base, size);
            if (![gBBLoggedPkg containsObject:full]) {
                [gBBLoggedPkg addObject:full];
                BBLog(@"pkg(候选) %@ size=%llu", full, size);
            }
        }
        return;
    }

    if ([base isEqualToString:@"game.js"] || ([ext isEqualToString:@"js"] && size == BB_JS_SIZE)) {
        if (size > 30 * 1024 * 1024) return;
        NSData *cur = [NSData dataWithContentsOfFile:full options:0 error:nil];
        if (!cur) return;
        NSData *p = BBPatchJSData(cur, NULL, NULL);
        if (p) {
            if (BBWriteInPlace(full, p)) {
                gBBReplaced++;
                BBLog(@"★ 磁盘改写明文 game.js 成功 -> %@", full);
            }
        }
        return;
    }

    if (size > 500000ULL) {
        @synchronized (gBBLock) {
            if ([gBBLastBig isEqualToString:@"-"]) gBBLastBig = [NSString stringWithFormat:@"%@(%llu)", base, size];
            else if (gBBLastBig.length < 60) gBBLastBig = [NSString stringWithFormat:@"%@ +%@(%llu)", gBBLastBig, base, size];
        }
    }
}

static void BBDiscoverDirs(int maxDepth, int maxVisited) {
    NSFileManager *fm = [NSFileManager defaultManager];
    static NSSet *skip = nil;
    if (!skip) {
        skip = [NSSet setWithArray:@[@"BDVideoCache", @"video", @"VideoCache", @"Music", @"Covers",
                                     @"covers", @"player", @"offline", @"image", @"images",
                                     @"image_cache", @"awemeCache", @"Video", @"music",
                                     @".Trash", @"tmp_video", @"AVAssetCache", @"Audio", @"audio"]];
    }
    NSMutableArray *qDirs = [NSMutableArray array];
    NSMutableArray *qDepth = [NSMutableArray array];
    @synchronized (gBBLock) {
        for (NSString *r in gBBDirs) { [qDirs addObject:r]; [qDepth addObject:@0]; }
    }
    NSUInteger head = 0;
    int visited = 0;
    while (head < qDirs.count && visited < maxVisited) {
        NSString *dir = qDirs[head];
        int depth = [qDepth[head] intValue];
        head++;
        if (depth > maxDepth) continue;
        visited++;
        NSArray *items = [fm contentsOfDirectoryAtPath:dir error:nil];
        BOOL hasPkg = NO;
        for (NSString *name in items) {
            @autoreleasepool {
                if ([skip containsObject:name]) continue;
                NSString *full = [dir stringByAppendingPathComponent:name];
                NSDictionary *a = [fm attributesOfItemAtPath:full error:nil];
                BOOL isDir = [a[NSFileType] isEqual:NSFileTypeDirectory];
                if (!isDir) {
                    if ([name hasSuffix:@".pkg"]) hasPkg = YES;
                    continue;
                }
                BOOL known = NO;
                @synchronized (gBBLock) {
                    if ([name rangeOfString:BB_APPID].location != NSNotFound) {
                        if (![gBBDirs containsObject:full]) [gBBDirs addObject:full];
                        known = YES;
                    }
                    if ([name isEqualToString:@"launchcache"] || [name isEqualToString:@"bdp"] ||
                        [name isEqualToString:@"appbrand"] || [name isEqualToString:@"mgl"] ||
                        [name rangeOfString:@"miniapp"].location != NSNotFound ||
                        [name rangeOfString:@"MiniApp"].location != NSNotFound) {
                        if (![gBBDirs containsObject:full]) [gBBDirs addObject:full];
                        known = YES;
                    }
                }
                if (!known && depth < maxDepth) {
                    [qDirs addObject:full];
                    [qDepth addObject:@(depth + 1)];
                }
            }
        }
        if (hasPkg) {
            @synchronized (gBBLock) {
                if (![gBBDirs containsObject:dir]) [gBBDirs addObject:dir];
            }
        }
    }
}

static void BBScanKnownDirs(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray *snapshot;
    @synchronized (gBBLock) { snapshot = [gBBDirs copy]; }
    for (NSString *d in snapshot) {
        if (![fm fileExistsAtPath:d]) continue;
        NSDirectoryEnumerator *en = [fm enumeratorAtPath:d];
        int cnt = 0;
        for (NSString *rel in en) {
            @autoreleasepool {
                if (++cnt > 6000) break;
                NSString *ext = rel.pathExtension.lowercaseString;
                NSString *base = rel.lastPathComponent;
                if (!([ext isEqualToString:@"pkg"] || [ext isEqualToString:@"js"] ||
                      [base isEqualToString:@"game.js"])) continue;
                BBProcessFile([d stringByAppendingPathComponent:rel]);
            }
        }
    }
}

// ---------------- 屏幕浮层（只读诊断） ----------------
static NSString *BBSnap(void) {
    @synchronized (gBBLock) {
        NSMutableString *s = [NSMutableString string];
        [s appendFormat:@"BB v25 pid=%d up=%lds\n", getpid(), (long)(time(NULL) - gBBCtorTime)];
        [s appendString:@"hk "];
        @synchronized (gBBHookStat) {
            NSArray *keys = [gBBHookStat.allKeys sortedArrayUsingSelector:@selector(compare:)];
            for (NSString *k in keys) [s appendFormat:@"%@=%@ ", k, gBBHookStat[k]];
        }
        [s appendString:@"\n"];
        [s appendFormat:@"cnt dec=%d decM=%d Lrd=%d Lgd=%d Hrd=%d\n", BBCntGet(@"dec"), BBCntGet(@"decM"),
         BBCntGet(@"Lrd"), BBCntGet(@"Lgd"), BBCntGet(@"Hrd")];
        [s appendFormat:@"cnt Las=%d Lad=%d Has=%d Had=%d Har=%d\n", BBCntGet(@"Las"), BBCntGet(@"Lad"),
         BBCntGet(@"Has"), BBCntGet(@"Had"), BBCntGet(@"Har")];
        [s appendFormat:@"dirs=%d pkg=%d rep=%d mem=%d skip=%d/%d\n", (int)gBBDirs.count, gBBFoundPkg, gBBReplaced,
         gBBMemPatch, gBBGmSkip, gBBOpSkip];
        [s appendFormat:@"patch:%@\n", gBBLastPatch];
        [s appendFormat:@"dec:%@\n", gBBLastDec];
        [s appendFormat:@"rd:%@\n", gBBLastRead];
        [s appendFormat:@"sig:%@\n", gBBLastSig];
        [s appendFormat:@"dM:%@\n", gBBLastDecM];
        [s appendFormat:@"big:%@\n", gBBLastBig];
        if (gBBPkgList.count) [s appendFormat:@"pkg:%@\n", [gBBPkgList componentsJoinedByString:@","]];
        NSArray *rec = gBBRecent.count > 3 ? [gBBRecent subarrayWithRange:NSMakeRange(gBBRecent.count - 3, 3)] : gBBRecent;
        for (NSString *l in rec) [s appendFormat:@">%@\n", l];
        return s;
    }
}

static void BBOverlayCreate(void) {
    if (gBBWin) return;
    if (@available(iOS 13.0, *)) {
        UIWindowScene *ws = nil;
        for (UIScene *sc in UIApplication.sharedApplication.connectedScenes) {
            if ([sc isKindOfClass:[UIWindowScene class]]) {
                ws = (UIWindowScene *)sc;
                if (sc.activationState == UISceneActivationStateForegroundActive) break;
            }
        }
        if (!ws) return;
        CGRect f = UIScreen.mainScreen.bounds;
        UIWindow *w = [[UIWindow alloc] initWithWindowScene:ws];
        w.frame = f;
        w.windowLevel = UIWindowLevelStatusBar + 100;
        w.backgroundColor = [UIColor clearColor];
        w.userInteractionEnabled = NO;
        UIViewController *vc = [[UIViewController alloc] init];
        vc.view.backgroundColor = [UIColor clearColor];
        vc.view.userInteractionEnabled = NO;
        w.rootViewController = vc;
        UILabel *l = [[UILabel alloc] initWithFrame:CGRectMake(3, 44, f.size.width - 6, 290)];
        l.numberOfLines = 0;
        l.lineBreakMode = NSLineBreakByCharWrapping;
        if (@available(iOS 13.0, *)) l.font = [UIFont monospacedSystemFontOfSize:9 weight:UIFontWeightMedium];
        else l.font = [UIFont systemFontOfSize:9];
        l.textColor = [UIColor colorWithRed:0.45 green:1.0 blue:0.45 alpha:1.0];
        l.backgroundColor = [UIColor colorWithWhite:0.0 alpha:0.62];
        l.userInteractionEnabled = NO;
        [vc.view addSubview:l];
        w.hidden = NO;
        gBBWin = w;
        gBBLabel = l;
        BBLog(@"overlay created %@", NSStringFromCGRect(f));
    }
}

static void BBTick(void) {
    @try {
        if (!gBBWin) BBOverlayCreate();
        if (!gBBWin) return;
        long up = (long)(time(NULL) - gBBCtorTime);
        if (up > 900) { gBBWin.hidden = YES; return; }
        gBBWin.hidden = NO;
        gBBLabel.text = BBSnap();
    } @catch (NSException *e) { }
}

static void BBScheduleOverlay(int n) {
    if (n <= 0) return;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        BBTick();
        BBScheduleOverlay(n - 1);
    });
}

static void BBScanPass(int pass) {
    BBInstallHooks();
    if (pass == 1 || pass % 10 == 0) BBDiscoverDirs(8, 3000);
    BBInstallHooks();
    BBScanKnownDirs();
}

__attribute__((constructor)) static void BBInit(void) {
    @autoreleasepool {
        gBBCtorTime = time(NULL);
        gBBLock = [[NSRecursiveLock alloc] init];
        gBBDirs = [NSMutableArray array];
        gBBLoggedPkg = [NSMutableSet set];
        gBBRecent = [NSMutableArray array];
        gBBPkgList = [NSMutableArray array];
        gBBHookStat = [NSMutableDictionary dictionary];
        gBBCnt = [NSMutableDictionary dictionary];
        gBBLogPath = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/banbypass.log"];
        gBBBackupPath = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/banbypass_orig_b8a4618.pkg"];
        NSString *crashLog = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/banbypass_crash.log"];
        strncpy(gBBCrashPath, crashLog.UTF8String ?: "", sizeof(gBBCrashPath) - 1);
        BBInstallCrashHandler();
        NSBundle *b = [NSBundle mainBundle];
        NSString *rp = [b pathForResource:@"b8a4618_fix" ofType:@"pkg"];
        gBBPatched = [NSData dataWithContentsOfFile:rp options:0 error:nil];
        BBLog(@"==== BanBypass v25 loaded: pid=%d bundle=%@ ver=%@/%@ res=%@ bytes=%lu ====",
              getpid(), b.bundleIdentifier,
              [b objectForInfoDictionaryKey:@"CFBundleShortVersionString"],
              [b objectForInfoDictionaryKey:@"CFBundleVersion"],
              rp.lastPathComponent, (unsigned long)gBBPatched.length);
        if (gBBPatched.length != BB_ORIG_SIZE) {
            BBLog(@"补丁包资源缺失或大小不符（%lu != %lu），磁盘替换停用（内存 hook 仍生效）",
                  (unsigned long)gBBPatched.length, (unsigned long)BB_ORIG_SIZE);
            gBBPatched = nil;
        }
        NSMutableArray *roots = [NSMutableArray array];
        [roots addObject:NSHomeDirectory()];
        [roots addObject:NSTemporaryDirectory()];
        NSFileManager *fm = [NSFileManager defaultManager];
        for (NSString *gid in @[@"group.com.soda.music.groups", @"group.com.soda.music.widget", @"group.com.soda.music"]) {
            NSURL *u = [fm containerURLForSecurityApplicationGroupIdentifier:gid];
            if (u && u.path) {
                [roots addObject:u.path];
                BBLog(@"group container %@ -> %@", gid, u.path);
            }
        }
        @synchronized (gBBLock) {
            for (NSString *r in roots) if (r && ![gBBDirs containsObject:r]) [gBBDirs addObject:r];
        }
        BBScheduleOverlay(1000);
        dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
            @autoreleasepool {
                sleep(1);
                for (int i = 1; i <= 200; i++) {
                    @autoreleasepool {
                        BBScanPass(i);
                    }
                    sleep(i < 60 ? 3 : 30);
                }
            }
        });
    }
}
