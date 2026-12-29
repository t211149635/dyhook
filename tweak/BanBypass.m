// BanBypass.m v22 — 《守了个桥》(appid tt818df7301e82d58b02) 封禁弹窗屏蔽（iOS 注入版）
//
// 背景：号1 被服务端封禁后，游戏 JS（game.js）里的 BanUI 会在进入游戏时弹
//   「您的账户涉及非法篡改游戏数据，已经封禁处理」并挡住游戏画面。
// 做法：P1 i.gmssbo6q=function(e){r.showUI({type:e})} -> 函数体改成 return;（BanUI 总入口失效）
//       P2 !e||"openid_ban"!=e.errmsg                -> !e||!0（上传返回 openid_ban 走正常分支）
// v22 三条腿一起上（不依赖某个固定版本）：
//   1) 沙盒扫描：把缓存的原版游戏包（md5 已知）就地替换为随 IPA 打包的补丁包 b8a4618_fix.pkg；
//   2) 内存 hook：BDPPkgFileDecrypter / BDPODRXLoader 读出 game.js 明文时，现场做两处等长替换（任意版本有效）；
//   3) 诊断：首轮扫描后弹一次系统框显示扫描/命中结果，同时写 Documents/banbypass.log。
// 不联网、不动服务器、不改存档。

#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonDigest.h>
#import <UIKit/UIKit.h>
#import <dispatch/dispatch.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <unistd.h>

#define BB_APPID      @"tt818df7301e82d58b02"
#define BB_ORIG_MD5   @"b8a46180db299ab2600d77aa5ba05fe2"
#define BB_PATCH_MD5  @"60311d48ff3b421de7f1b29bc32a12b7"
#define BB_ORIG_SIZE  10481328UL
#define BB_JS_SIZE    8943568UL

static NSData *gBBPatched = nil;
static NSString *gBBLogPath = nil;
static NSString *gBBBackupPath = nil;
static NSLock *gBBLogLock = nil;
static NSMutableArray<NSString *> *gBBDirs = nil;
static NSMutableSet<NSString *> *gBBLoggedPkg = nil;
static int gBBReplaced = 0, gBBReplFail = 0, gBBMemPatch = 0, gBBHookOK = 0, gBBHookTry = 0;
static int gBBFoundPkg = 0;
static NSString *gBBLastPkgInfo = @"(none)";
static BOOL gBBAlertShown = NO;
static BOOL gBBHooksDone = NO;

static void BBLog(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[BanBypass] %@", msg);
    if (!gBBLogPath) return;
    @synchronized (gBBLogLock) {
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

static NSString *BBMD5Hex(NSData *d) {
    unsigned char out[CC_MD5_DIGEST_LENGTH];
    CC_MD5(d.bytes, (CC_LONG)d.length, out);
    NSMutableString *s = [NSMutableString stringWithCapacity:32];
    for (int i = 0; i < CC_MD5_DIGEST_LENGTH; i++) [s appendFormat:@"%02x", out[i]];
    return s;
}

static BOOL BBReplaceEqualOnce(NSMutableData *data, NSData *from, NSData *to) {
    if (from.length == 0 || from.length != to.length) return NO;
    NSRange r = [data rangeOfData:from options:0 range:NSMakeRange(0, data.length)];
    if (r.location == NSNotFound) return NO;
    memcpy((uint8_t *)data.mutableBytes + r.location, to.bytes, to.length);
    return YES;
}

static NSData *BBBuildJSRepl1A(void) { return [@"i.gmssbo6q=function(e){r.showUI({type:e})}" dataUsingEncoding:NSUTF8StringEncoding]; }
static NSData *BBBuildJSRepl1B(void) {
    NSMutableString *body = [NSMutableString stringWithString:@"{return;"];
    while (body.length < 20) [body appendString:@" "];
    [body appendString:@"}"];
    return [[@"i.gmssbo6q=function(e)" stringByAppendingString:body] dataUsingEncoding:NSUTF8StringEncoding];
}
static NSData *BBBuildJSRepl2A(void) { return [@"!e||\"openid_ban\"!=e.errmsg" dataUsingEncoding:NSUTF8StringEncoding]; }
static NSData *BBBuildJSRepl2B(void) {
    NSMutableString *s = [NSMutableString stringWithString:@"!e||!0"];
    while (s.length < 26) [s appendString:@" "];
    return [s dataUsingEncoding:NSUTF8StringEncoding];
}

// 给一段明文 JS 做两处等长替换；有命中返回新对象，否则返回原对象
static id BBPatchGameJSData(id dataObj) {
    if (![dataObj isKindOfClass:[NSData class]]) return dataObj;
    NSData *in = (NSData *)dataObj;
    if (in.length < 1000 || in.length > 30 * 1024 * 1024) return dataObj;
    NSData *a1 = BBBuildJSRepl1A(), *a2 = BBBuildJSRepl2A();
    BOOL has1 = [in rangeOfData:a1 options:0 range:NSMakeRange(0, in.length)].location != NSNotFound;
    BOOL has2 = [in rangeOfData:a2 options:0 range:NSMakeRange(0, in.length)].location != NSNotFound;
    if (!has1 && !has2) return dataObj;
    NSMutableData *md = [in mutableCopy];
    BOOL c1 = has1 && BBReplaceEqualOnce(md, a1, BBBuildJSRepl1B());
    BOOL c2 = has2 && BBReplaceEqualOnce(md, a2, BBBuildJSRepl2B());
    if (!c1 && !c2) return dataObj;
    gBBMemPatch++;
    BBLog(@"★ 内存补丁 game.js 成功 (P1=%d P2=%d len=%lu)", c1, c2, (unsigned long)in.length);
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

// ---------------- 运行时 hook：直接改内存里读到的 game.js ----------------
static id (*gOrigDecryptFile)(id, SEL, id, id) = NULL;
static id (*gOrigReadSync)(id, SEL, id, NSError **) = NULL;
static id (*gOrigGetData)(id, SEL, id, unsigned long long, unsigned long long, NSError **) = NULL;
static int gBBDecLogCnt = 0;

static id BBHookDecryptFile(id self, SEL _cmd, id name, id data) {
    id r = gOrigDecryptFile ? gOrigDecryptFile(self, _cmd, name, data) : nil;
    @try {
        NSString *n = [name isKindOfClass:[NSString class]] ? (NSString *)name : @"";
        if ([n rangeOfString:@"game.js"].location != NSNotFound) {
            BBLog(@"[hook decryptFile] name=%@ in=%lu out=%lu", n,
                  (unsigned long)[data length], (unsigned long)[r length]);
            return BBPatchGameJSData(r);
        } else if (gBBDecLogCnt < 6) {
            gBBDecLogCnt++;
            BBLog(@"[hook decryptFile] (sample) name=%@ in=%lu out=%lu", n,
                  (unsigned long)[data length], (unsigned long)[r length]);
        }
    } @catch (NSException *e) { }
    return r;
}

static id BBHookReadSync(id self, SEL _cmd, id path, NSError **err) {
    id r = gOrigReadSync ? gOrigReadSync(self, _cmd, path, err) : nil;
    @try {
        if ([path isKindOfClass:[NSString class]] &&
            [(NSString *)path rangeOfString:@"game.js"].location != NSNotFound) {
            BBLog(@"[hook readSync] path=%@ len=%lu", path, (unsigned long)[r length]);
            return BBPatchGameJSData(r);
        }
    } @catch (NSException *e) { }
    return r;
}

static id BBHookGetData(id self, SEL _cmd, id path, unsigned long long off, unsigned long long size, NSError **err) {
    id r = gOrigGetData ? gOrigGetData(self, _cmd, path, off, size, err) : nil;
    @try {
        if ([path isKindOfClass:[NSString class]] &&
            [(NSString *)path rangeOfString:@"game.js"].location != NSNotFound) {
            id p = BBPatchGameJSData(r);
            if (p != r) BBLog(@"[hook getData] path=%@ off=%llu size=%llu", path, off, size);
            return p;
        }
    } @catch (NSException *e) { }
    return r;
}

static void BBHookOne(const char *clsName, const char *selName, IMP hook, void **origOut) {
    gBBHookTry++;
    Class c = objc_getClass(clsName);
    if (!c) { BBLog(@"[hook] class not found: %s", clsName); return; }
    SEL s = sel_registerName(selName);
    Method m = class_getInstanceMethod(c, s);
    if (!m) { BBLog(@"[hook] method not found: -[%s %s]", clsName, selName); return; }
    IMP prev = method_setImplementation(m, hook);
    if (origOut) *origOut = (void *)prev;
    gBBHookOK++;
    BBLog(@"[hook] OK -[%s %s]", clsName, selName);
}

static void BBInstallHooks(void) {
    if (gBBHooksDone) return;
    BOOL any = objc_getClass("BDPPkgFileDecrypter") || objc_getClass("BDPODRXLoader");
    if (!any) return;
    BBHookOne("BDPPkgFileDecrypter", "decryptFileWithName:data:", (IMP)BBHookDecryptFile, (void **)&gOrigDecryptFile);
    BBHookOne("BDPODRXLoader", "readDataWithFilePath:error:", (IMP)BBHookReadSync, (void **)&gOrigReadSync);
    BBHookOne("BDPODRXLoader", "getDataWithFilePath:offset:size:error:", (IMP)BBHookGetData, (void **)&gOrigGetData);
    gBBHooksDone = (gBBHookOK > 0);
}

// ---------------- 沙盒扫描 ----------------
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
            if ([m isEqualToString:BB_PATCH_MD5]) return;        // 已是补丁版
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
        } else if (size > 200000ULL) {
            gBBFoundPkg++;
            gBBLastPkgInfo = [NSString stringWithFormat:@"%@ (%lluB)", base, size];
            if (![gBBLoggedPkg containsObject:full]) {
                [gBBLoggedPkg addObject:full];
                BBLog(@"pkg(候选) %@ size=%llu（不是已知版本，未替换）", full, size);
            }
        }
        return;
    }

    if ([base isEqualToString:@"game.js"] || ([ext isEqualToString:@"js"] && size == BB_JS_SIZE)) {
        if (size > 30 * 1024 * 1024) return;
        NSData *cur = [NSData dataWithContentsOfFile:full options:0 error:nil];
        if (!cur) return;
        id p = BBPatchGameJSData(cur);
        if (p != cur) {
            if (BBWriteInPlace(full, (NSData *)p)) {
                gBBReplaced++;
                BBLog(@"★ 磁盘改写明文 game.js 成功 -> %@", full);
            }
        }
    }
}

// BFS 找目录：名字含 appid / 名字是 launchcache、bdp 等 / 目录里出现 .pkg
static void BBDiscoverDirs(int maxDepth, int maxVisited) {
    NSFileManager *fm = [NSFileManager defaultManager];
    static NSSet *skip = nil;
    if (!skip) {
        skip = [NSSet setWithArray:@[@"BDVideoCache", @"video", @"VideoCache", @"Music", @"Covers",
                                     @"covers", @"player", @"offline", @"image", @"images",
                                     @"image_cache", @"awemeCache", @"Video", @"music",
                                     @".Trash", @"tmp_video"]];
    }
    NSMutableArray *qDirs = [NSMutableArray arrayWithObject:NSHomeDirectory()];
    NSMutableArray *qDepth = [NSMutableArray arrayWithObject:@0];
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
                if ([name rangeOfString:BB_APPID].location != NSNotFound) {
                    if (![gBBDirs containsObject:full]) [gBBDirs addObject:full];
                    continue;
                }
                if ([name isEqualToString:@"launchcache"] || [name isEqualToString:@"bdp"] ||
                    [name isEqualToString:@"appbrand"] || [name isEqualToString:@"mgl"]) {
                    if (![gBBDirs containsObject:full]) [gBBDirs addObject:full];
                }
                if (depth < maxDepth) {
                    [qDirs addObject:full];
                    [qDepth addObject:@(depth + 1)];
                }
            }
        }
        if (hasPkg && ![gBBDirs containsObject:dir]) [gBBDirs addObject:dir];
    }
}

static void BBScanKnownDirs(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray *snapshot = [gBBDirs copy];
    for (NSString *d in snapshot) {
        if (![fm fileExistsAtPath:d]) continue;
        NSDirectoryEnumerator *en = [fm enumeratorAtPath:d];
        int cnt = 0;
        for (NSString *rel in en) {
            @autoreleasepool {
                if (++cnt > 4000) break;
                NSString *ext = rel.pathExtension.lowercaseString;
                NSString *base = rel.lastPathComponent;
                if (!([ext isEqualToString:@"pkg"] || [ext isEqualToString:@"js"] ||
                      [base isEqualToString:@"game.js"])) continue;
                BBProcessFile([d stringByAppendingPathComponent:rel]);
            }
        }
    }
}

// ---------------- 诊断弹窗 ----------------
static void BBShowDiagAlert(NSString *msg) {
    dispatch_async(dispatch_get_main_queue(), ^{
        @try {
            UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"BanBypass v22 诊断"
                                                                        message:msg
                                                                 preferredStyle:UIAlertControllerStyleAlert];
            [ac addAction:[UIAlertAction actionWithTitle:@"知道了" style:UIAlertActionStyleDefault handler:nil]];
            UIWindow *w = nil;
            for (UIScene *sc in [UIApplication sharedApplication].connectedScenes) {
                if ([sc isKindOfClass:[UIWindowScene class]]) {
                    for (UIWindow *ww in ((UIWindowScene *)sc).windows) {
                        if (ww.isKeyWindow) { w = ww; break; }
                    }
                }
            }
            UIViewController *vc = w.rootViewController;
            while (vc.presentedViewController) vc = vc.presentedViewController;
            if (vc) [vc presentViewController:ac animated:YES completion:nil];
            else BBLog(@"诊断弹窗: 找不到 rootViewController");
        } @catch (NSException *e) {
            BBLog(@"诊断弹窗异常: %@", e.reason);
        }
    });
}

static void BBMaybeAlert(int pass) {
    if (gBBAlertShown || pass < 2) return;
    gBBAlertShown = YES;
    NSMutableString *m = [NSMutableString string];
    [m appendFormat:@"hook: %d/%d 成功, 内存补丁:%d\n", gBBHookOK, gBBHookTry, gBBMemPatch];
    [m appendFormat:@"扫描目录: %lu 个\n", (unsigned long)gBBDirs.count];
    if (gBBDirs.count > 0) {
        NSString *d0 = gBBDirs.firstObject;
        [m appendFormat:@"%@\n", d0.length > 60 ? [@"..." stringByAppendingString:[d0 substringFromIndex:d0.length - 56]] : d0];
    }
    [m appendFormat:@"磁盘替换:%d 失败:%d 候选pkg:%d\n", gBBReplaced, gBBReplFail, gBBFoundPkg];
    [m appendFormat:@"%@\n", gBBLastPkgInfo];
    [m appendString:@"日志:Documents/banbypass.log"];
    BBShowDiagAlert(m);
}

static int BBScanPass(int pass) {
    BBInstallHooks();
    if (pass == 1 || pass % 10 == 0) BBDiscoverDirs(9, 8000);
    BBInstallHooks();
    BBScanKnownDirs();
    BBMaybeAlert(pass);
    return (int)gBBDirs.count;
}

__attribute__((constructor)) static void BBInit(void) {
    @autoreleasepool {
        gBBLogLock = [[NSLock alloc] init];
        gBBDirs = [NSMutableArray array];
        gBBLoggedPkg = [NSMutableSet set];
        gBBLogPath = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/banbypass.log"];
        gBBBackupPath = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/banbypass_orig_b8a4618.pkg"];
        NSBundle *b = [NSBundle mainBundle];
        NSString *rp = [b pathForResource:@"b8a4618_fix" ofType:@"pkg"];
        gBBPatched = [NSData dataWithContentsOfFile:rp options:0 error:nil];
        BBLog(@"==== BanBypass v22 loaded: pid=%d bundle=%@ resource=%@ bytes=%lu ====",
              getpid(), b.bundleIdentifier, rp.lastPathComponent, (unsigned long)gBBPatched.length);
        if (gBBPatched.length != BB_ORIG_SIZE) {
            BBLog(@"补丁包资源缺失或大小不符（%lu != %lu），磁盘替换停用（内存 hook 仍生效）",
                  (unsigned long)gBBPatched.length, (unsigned long)BB_ORIG_SIZE);
            gBBPatched = nil;
        }
        dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_LOW, 0), ^{
            @autoreleasepool {
                sleep(2);
                for (int i = 1; i <= 200; i++) {
                    @autoreleasepool {
                        int n = BBScanPass(i);
                        if (i == 1 || i == 2)
                            BBLog(@"pass %d 结束 目录=%d hook=%d/%d 替换=%d 内存补丁=%d",
                                  i, n, gBBHookOK, gBBHookTry, gBBReplaced, gBBMemPatch);
                    }
                    sleep(i < 60 ? 3 : 30);
                }
            }
        });
    }
}
