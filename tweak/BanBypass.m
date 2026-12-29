// BanBypass.m v24 — 《守了个桥》(appid tt818df7301e82d58b02) 封禁弹窗屏蔽（iOS 注入版）
//
// v23 真机反馈：dylib 已加载、9 个 hook 全部安装 OK，但一进游戏整个 App 闪退。
// 排查出 v23 两个可能导致闪退/失效的缺陷，v24 修正：
//   1) 找 gmssbo6q 时只找第一次出现（那是调用点 r.gmssbo6q()），插 return; 破坏了无关代码；
//      v24 改为识别定义 gmssbo6q=function(...){...}，并用括号配对把函数体内容整体替换为 "return;" + 空格（等长）。
//   2) 异步 completion block 的包装没有校验参数类型（若 block 第一个参数是 BOOL 等非对象值，isKindOfClass 会崩）；
//      v24 先读取 block 签名，按签名里的类型只对对象参数尝试补丁；签名解析失败则不包装原样传递。
//   3) 全部内存补丁改为等长（不增删长度）：gmssbo6q 函数体改写 + "openid_ban" 字符串等长替换。
//   4) 新增 hook：-[BDPPkgFileDecrypter decryptedMutableData:inRange:]（日志 + 若是 NSMutableData 就地等长补丁）。
//   5) 浮层显示各 hook 调用计数与 block 签名，便于定位真实读取路径。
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
static int gBBReplaced = 0, gBBReplFail = 0, gBBMemPatch = 0, gBBHookOK = 0;
static int gBBDecN = 0, gBBReadN = 0, gBBFoundPkg = 0;
static time_t gBBCtorTime = 0;
static UIWindow *gBBWin = nil;
static UILabel *gBBLabel = nil;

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

static BOOL BBReplaceEqualAll(NSMutableData *md, const void *fromB, NSUInteger flen, const void *toB, NSUInteger tlen) {
    if (flen == 0 || flen != tlen) return NO;
    BOOL any = NO;
    NSRange search = NSMakeRange(0, md.length);
    for (int guard = 0; guard < 8; guard++) {
        NSRange r = [md rangeOfData:[NSData dataWithBytes:fromB length:flen] options:0 range:search];
        if (r.location == NSNotFound) break;
        memcpy((uint8_t *)md.mutableBytes + r.location, toB, tlen);
        any = YES;
        NSUInteger next = r.location + tlen;
        if (next >= md.length) break;
        search = NSMakeRange(next, md.length - next);
    }
    return any;
}

// 从 openPos（指向 '{'）开始做括号配对，返回匹配的 '}' 下标；失败返回 NSNotFound
static NSUInteger BBMatchBrace(const uint8_t *p, NSUInteger n, NSUInteger openPos) {
    if (openPos >= n || p[openPos] != '{') return NSNotFound;
    int depth = 0;
    NSUInteger lim = openPos + 4096;
    if (lim > n) lim = n;
    for (NSUInteger i = openPos; i < lim; i++) {
        if (p[i] == '{') depth++;
        else if (p[i] == '}') {
            depth--;
            if (depth == 0) return i;
        }
    }
    return NSNotFound;
}

// 找 gmssbo6q 的函数定义体 '{' 位置（要求 gmssbo6q =/: function ( ... ) { ），找不到返回 -1
static NSInteger BBFindGmssDefBody(const uint8_t *p, NSUInteger n) {
    const char *needle = "gmssbo6q";
    NSUInteger nl = 8;
    for (NSUInteger i = 0; i + nl < n; i++) {
        if (p[i] != 'g') continue;
        if (memcmp(p + i, needle, nl) != 0) continue;
        NSUInteger j = i + nl;
        while (j < n && (p[j] == ' ' || p[j] == '\t' || p[j] == '\n' || p[j] == '\r')) j++;
        if (j < n && (p[j] == '=' || p[j] == ':')) j++;
        else continue;
        while (j < n && (p[j] == ' ' || p[j] == '\t')) j++;
        if (j + 8 > n || memcmp(p + j, "function", 8) != 0) continue;
        j += 8;
        while (j < n && (p[j] == ' ' || p[j] == '\t')) j++;
        if (j >= n || p[j] != '(') continue;
        NSUInteger k = j + 1;
        while (k < n && k < j + 80 && p[k] != ')') k++;
        if (k >= n || p[k] != ')') continue;
        k++;
        while (k < n && (p[k] == ' ' || p[k] == '\t' || p[k] == '\n' || p[k] == '\r')) k++;
        if (k < n && p[k] == '{') return (NSInteger)k;
    }
    return -1;
}

// 在内存里对 JS 明文打两处等长补丁；有改动返回新 NSData（同长度），否则返回 nil
static NSData *BBPatchJSData(id dataObj) {
    if (!BBObjOK(dataObj)) return nil;
    if (![dataObj isKindOfClass:[NSData class]]) return nil;
    NSData *in = (NSData *)dataObj;
    if (in.length < 200 || in.length > 40 * 1024 * 1024) return nil;
    const uint8_t *p = in.bytes;
    NSUInteger n = in.length;
    BOOL hasGmAny = BBMemmem(p, n, "gmssbo6q", 8) != NULL;
    BOOL hasOp = BBMemmem(p, n, "\"openid_ban\"", 12) != NULL;
    if (!hasGmAny && !hasOp) return nil;

    NSInteger gmBody = hasGmAny ? BBFindGmssDefBody(p, n) : -1;
    if (gmBody < 0 && !hasOp) return nil;

    NSMutableData *md = [in mutableCopy];
    BOOL didGm = NO, didOp = NO;

    if (gmBody >= 0) {
        NSUInteger open = (NSUInteger)gmBody;
        NSUInteger close = BBMatchBrace(md.bytes, md.length, open);
        if (close != NSNotFound && close > open + 1) {
            NSUInteger innerLen = close - open - 1;
            if (innerLen >= 7) {
                uint8_t *q = (uint8_t *)md.mutableBytes;
                memcpy(q + open + 1, "return;", 7);
                memset(q + open + 8, ' ', innerLen - 7);
                didGm = YES;
            }
        }
    }
    if (hasOp) {
        didOp = BBReplaceEqualAll(md, "\"openid_ban\"", 12, "!0/*xxxxxx*/", 12);
    }
    if (!didGm && !didOp) return nil;

    gBBMemPatch++;
    BBLog(@"★ 内存补丁 JS 成功 (gmssbo6q=%d openid_ban=%d len=%lu)",
          didGm, didOp, (unsigned long)in.length);
    return [md copy];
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
        if (!(b->flags & (1 << 30))) return nil;         // BLOCK_HAS_SIGNATURE
        const char *s = b->descriptor->signature;
        if (!s) return nil;
        return [NSString stringWithUTF8String:s];
    } @catch (NSException *e) { }
    return nil;
}

// 解析 block 签名，返回 objMask（bit i=1 表示第 i 个参数是对象）；解析失败返回 -1
static int BBSigObjMask(NSString *sig, int *outArgc) {
    if (!sig) return -1;
    const char *s = sig.UTF8String;
    size_t len = strlen(s), i = 0;
    while (i < len && strchr("rnNoORV", s[i])) i++;
    if (i >= len || s[i] != 'v') return -1;               // 只处理 void 返回
    i++;
    while (i < len && isdigit((unsigned char)s[i])) i++;
    if (i + 1 < len && s[i] == '@' && s[i + 1] == '?') {  // self: @?
        i += 2;
        while (i < len && isdigit((unsigned char)s[i])) i++;
    } else return -1;
    int mask = 0, n = 0;
    while (i < len && n < 3) {
        while (i < len && strchr("rnNoORV", s[i])) i++;
        if (i >= len) break;
        char c = s[i];
        if (c == '@') {
            i++;
            if (i < len && s[i] == '"') {
                i++;
                while (i < len && s[i] != '"') i++;
                if (i < len) i++;
            }
            mask |= (1 << n);
        } else if (c == '{') {
            int d = 0;
            while (i < len) {
                if (s[i] == '{') d++;
                else if (s[i] == '}') { d--; if (d == 0) { i++; break; } }
                i++;
            }
        } else if (c == '^') {
            i++;
            while (i < len && strchr("rnNoORV", s[i])) i++;
            if (i < len) i++;
            while (i < len && (s[i] == '@' || s[i] == '*')) i++;
        } else if (c == '?') {
            return -1;                                   // 函数指针参数，放弃包装
        } else {
            i++;
        }
        while (i < len && isdigit((unsigned char)s[i])) i++;
        n++;
    }
    if (outArgc) *outArgc = n;
    return mask;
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

typedef void (^BBBlk3)(id, id, id);

static id BBWrapCompletion(id orig, int mask) {
    if (!orig || mask < 0) return orig;
    BBBlk3 w = ^(id a, id b, id c) {
        id aa = a, bb = b, cc = c;
        @try {
            NSData *p;
            if ((mask & 1) && (p = BBPatchJSData(a))) aa = p;
            else if ((mask & 2) && (p = BBPatchJSData(b))) bb = p;
            else if ((mask & 4) && (p = BBPatchJSData(c))) cc = p;
        } @catch (NSException *e) { }
        ((BBBlk3)orig)(aa, bb, cc);
    };
    return [w copy];
}

static void BBLogReadPath(id path, NSString *tag) {
    @try {
        gBBReadN++;
        NSString *p = [path isKindOfClass:[NSString class]] ? (NSString *)path : @"";
        if ([p rangeOfString:@"game"].location != NSNotFound || [p hasSuffix:@".js"]) {
            @synchronized (gBBLock) {
                gBBLastRead = [NSString stringWithFormat:@"%@ %@", tag, p.lastPathComponent];
            }
            BBLog(@"[%@] %@", tag, p);
        }
    } @catch (NSException *e) { }
}

static id BBWrapAsyncCall(id self, SEL _cmd, id blk, NSString *tag, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, int shape) {
    id useBlk = blk;
    @try {
        NSString *sig = BBBlockSignature(blk);
        if (sig) {
            int argc = 0;
            int mask = BBSigObjMask(sig, &argc);
            @synchronized (gBBLock) {
                gBBLastSig = [NSString stringWithFormat:@"%@ %@ m=%d n=%d", tag, sig, mask, argc];
            }
            if (mask >= 0) useBlk = BBWrapCompletion(blk, mask);
        } else {
            @synchronized (gBBLock) { gBBLastSig = [NSString stringWithFormat:@"%@ sig=nil", tag]; }
        }
    } @catch (NSException *e) { }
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
            BBLog(@"[%@] %@ len=%lu", tag, p, (unsigned long)rlen);
        }
        NSData *pd = BBPatchJSData(r);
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
        NSData *pd = BBPatchJSData(r);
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
        if (hasGm || hasOp) {
            BBLog(@"[decM] len=%lu range=%lu,%lu gm=%d op=%d", (unsigned long)d.length,
                  (unsigned long)rng.location, (unsigned long)rng.length, hasGm, hasOp);
            NSData *pd = BBPatchJSData(d);
            if (pd && [buf isKindOfClass:[NSMutableData class]] && pd.length == d.length) {
                memcpy([(NSMutableData *)buf mutableBytes], pd.bytes, pd.length);
                @synchronized (gBBLock) { gBBLastDecM = [NSString stringWithFormat:@"★ in-place PATCH len=%lu", (unsigned long)pd.length]; }
                BBLog(@"★ decM 就地等长补丁成功 len=%lu", (unsigned long)pd.length);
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
                    gBBReplaced++;
                    NSString *m2 = BBMD5Hex([NSData dataWithContentsOfFile:full]);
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
        NSData *p = BBPatchJSData(cur);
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
        [s appendFormat:@"BB v24 pid=%d up=%lds\n", getpid(), (long)(time(NULL) - gBBCtorTime)];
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
        [s appendFormat:@"dirs=%d pkg=%d rep=%d mem=%d\n", (int)gBBDirs.count, gBBFoundPkg, gBBReplaced, gBBMemPatch];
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
        UILabel *l = [[UILabel alloc] initWithFrame:CGRectMake(3, 44, f.size.width - 6, 240)];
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
        NSBundle *b = [NSBundle mainBundle];
        NSString *rp = [b pathForResource:@"b8a4618_fix" ofType:@"pkg"];
        gBBPatched = [NSData dataWithContentsOfFile:rp options:0 error:nil];
        BBLog(@"==== BanBypass v24 loaded: pid=%d bundle=%@ ver=%@/%@ res=%@ bytes=%lu ====",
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
