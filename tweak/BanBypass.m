// BanBypass.m v23 — 《守了个桥》(appid tt818df7301e82d58b02) 封禁弹窗屏蔽（iOS 注入版）
//
// 背景：号1 被服务端封禁后，游戏 JS（game.js）里的 BanUI 会在进入游戏时弹
//   「您的账户涉及非法篡改游戏数据，已经封禁处理」并挡住游戏画面。
// 做法（不依赖某个固定版本，全部在内存里改 JS）：
//   P1 gmssbo6q 函数体开头插 return;  → BanUI 总入口失效（任意变量名/任意版本）
//   P2 "openid_ban" 字面量替换为 !0/*xxxxxx*/（等长 12 字节）→ 上传返回 openid_ban 不再进封禁分支
// v23 相对 v22：
//   - 屏幕顶部只读浮层（UIWindow overlay，不拦截触摸），每秒刷新实时状态，方便截图反馈：
//     hook 安装情况 / 目录数 / pkg 候选项 / dec 与 read 调用次数 / 最近解密或读取的文件名和大小 / 最近日志
//   - hook 面扩大：BDPODRXFileHandle 与 BDPODRXLoader 的同步/异步读、BDPPkgFileDecrypter 解密，
//     异步 completion block 也会尝试把 data 参数换成补丁后的数据
//   - 扫描根加入 App Group 容器（group.com.soda.music.groups 等）
//   - 日志仍写 Documents/banbypass.log
// 不联网、不动服务器、不改存档。

#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonDigest.h>
#import <UIKit/UIKit.h>
#import <dispatch/dispatch.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <unistd.h>
#import <time.h>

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
static NSString *gBBLastDec = @"-";
static NSString *gBBLastRead = @"-";
static NSString *gBBLastBig = @"-";
static NSString *gBBGrep = @"-";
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

static NSString *BBMD5Hex(NSData *d) {
    unsigned char out[CC_MD5_DIGEST_LENGTH];
    CC_MD5(d.bytes, (CC_LONG)d.length, out);
    NSMutableString *s = [NSMutableString stringWithCapacity:32];
    for (int i = 0; i < CC_MD5_DIGEST_LENGTH; i++) [s appendFormat:@"%02x", out[i]];
    return s;
}

static BOOL BBReplaceEqualAll(NSMutableData *md, NSData *from, NSData *to) {
    if (from.length == 0 || from.length != to.length) return NO;
    BOOL any = NO;
    NSRange search = NSMakeRange(0, md.length);
    for (int guard = 0; guard < 8; guard++) {
        NSRange r = [md rangeOfData:from options:0 range:search];
        if (r.location == NSNotFound) break;
        memcpy((uint8_t *)md.mutableBytes + r.location, to.bytes, to.length);
        any = YES;
        NSUInteger next = r.location + to.length;
        if (next >= md.length) break;
        search = NSMakeRange(next, md.length - next);
    }
    return any;
}

// 在内存里对 JS 明文打两处补丁；有改动返回新 NSData，否则返回 nil
static NSData *BBPatchJSData(id dataObj) {
    if (![dataObj isKindOfClass:[NSData class]]) return nil;
    NSData *in = (NSData *)dataObj;
    if (in.length < 200 || in.length > 40 * 1024 * 1024) return nil;
    static NSData *mGm = nil, *mOp = nil, *mBrace = nil, *mRet = nil;
    static NSData *mOpRep = nil;
    if (!mGm) {
        mGm = [@"gmssbo6q" dataUsingEncoding:NSUTF8StringEncoding];
        mOp = [@"\"openid_ban\"" dataUsingEncoding:NSUTF8StringEncoding];
        mBrace = [@"{" dataUsingEncoding:NSUTF8StringEncoding];
        mRet = [@"return;" dataUsingEncoding:NSUTF8StringEncoding];
        mOpRep = [@"!0/*xxxxxx*/" dataUsingEncoding:NSUTF8StringEncoding];
    }
    NSRange full = NSMakeRange(0, in.length);
    NSRange rGm = [in rangeOfData:mGm options:0 range:full];
    NSRange rOp = [in rangeOfData:mOp options:0 range:full];
    BOOL hasGm = rGm.location != NSNotFound;
    BOOL hasOp = rOp.location != NSNotFound;
    if (!hasGm && !hasOp) return nil;

    NSMutableData *md = [in mutableCopy];
    BOOL didGm = NO, didOp = NO;

    if (hasGm) {
        // 找 gmssbo6q 之后最近的 "{"，在 "{" 后面插 "return;"
        NSUInteger gmPos = [md rangeOfData:mGm options:0 range:NSMakeRange(0, md.length)].location;
        if (gmPos != NSNotFound) {
            NSUInteger lim = MIN(md.length, gmPos + 200);
            NSRange br = [md rangeOfData:mBrace options:0 range:NSMakeRange(gmPos, lim - gmPos)];
            if (br.location != NSNotFound) {
                [md replaceBytesInRange:NSMakeRange(br.location + 1, 0) withBytes:mRet.bytes length:mRet.length];
                didGm = YES;
            }
        }
    }
    if (hasOp) {
        didOp = BBReplaceEqualAll(md, mOp, mOpRep);
    }
    if (!didGm && !didOp) return nil;

    gBBMemPatch++;
    BBLog(@"★ 内存补丁 JS 成功 (gmssbo6q=%d openid_ban=%d len=%lu->%lu)",
          didGm, didOp, (unsigned long)in.length, (unsigned long)md.length);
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

// ---------------- hooks ----------------
static id (*gO_dec)(id, SEL, id, id) = NULL;
static id (*gO_rdL)(id, SEL, id, NSError **) = NULL;
static id (*gO_gdL)(id, SEL, id, unsigned long long, unsigned long long, NSError **) = NULL;
static id (*gO_rdH)(id, SEL, id, NSError **) = NULL;
static void (*gO_aL)(id, SEL, id, id, id) = NULL;
static void (*gO_adL)(id, SEL, id, BOOL, id, id) = NULL;
static void (*gO_aH)(id, SEL, id, id, id) = NULL;
static void (*gO_adH)(id, SEL, id, BOOL, id, id) = NULL;
static void (*gO_arH)(id, SEL, id, id, BOOL, id, id) = NULL;

typedef void (^BBBlk3)(id, id, id);

static id BBWrapBlk3(id orig) {
    if (!orig) return nil;
    BBBlk3 w = ^(id a, id b, id c) {
        id aa = a, bb = b, cc = c;
        @try {
            NSData *p = BBPatchJSData(a);
            if (p) { aa = p; }
            else {
                p = BBPatchJSData(b);
                if (p) { bb = p; }
                else {
                    p = BBPatchJSData(c);
                    if (p) { cc = p; }
                }
            }
        } @catch (NSException *e) { }
        ((BBBlk3)orig)(aa, bb, cc);
    };
    return [w copy];
}

static void BBLogReadPath(id path, const char *tag) {
    @try {
        gBBReadN++;
        NSString *p = [path isKindOfClass:[NSString class]] ? (NSString *)path : @"";
        if ([p rangeOfString:@"game"].location != NSNotFound || [p hasSuffix:@".js"]) {
            @synchronized (gBBLock) {
                gBBLastRead = [NSString stringWithFormat:@"%@(%@)", p.lastPathComponent, p.pathExtension];
            }
            BBLog(@"[%s] %@", tag, p);
        }
    } @catch (NSException *e) { }
}

static id BBFinishRead(id r, id path, const char *tag) {
    @try {
        gBBReadN++;
        NSString *p = [path isKindOfClass:[NSString class]] ? (NSString *)path : @"";
        NSUInteger rlen = [r isKindOfClass:[NSData class]] ? [(NSData *)r length] : 0;
        if ([p rangeOfString:@"game"].location != NSNotFound || [p hasSuffix:@".js"]) {
            @synchronized (gBBLock) {
                gBBLastRead = [NSString stringWithFormat:@"%@(%lu)", p.lastPathComponent, (unsigned long)rlen];
            }
            BBLog(@"[%s] %@ len=%lu", tag, p, (unsigned long)rlen);
        }
        NSData *pd = BBPatchJSData(r);
        if (pd) {
            @synchronized (gBBLock) {
                gBBLastRead = [NSString stringWithFormat:@"%@(PATCHED %lu)", p.lastPathComponent, (unsigned long)pd.length];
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
        if ([n rangeOfString:@"game"].location != NSNotFound || gBBDecN <= 6) {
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

static id BBH_rdL(id self, SEL _cmd, id path, NSError **err) {
    id r = gO_rdL ? gO_rdL(self, _cmd, path, err) : nil;
    return BBFinishRead(r, path, "L.rd");
}

static id BBH_rdH(id self, SEL _cmd, id path, NSError **err) {
    id r = gO_rdH ? gO_rdH(self, _cmd, path, err) : nil;
    return BBFinishRead(r, path, "H.rd");
}

static id BBH_gdL(id self, SEL _cmd, id path, unsigned long long off, unsigned long long size, NSError **err) {
    id r = gO_gdL ? gO_gdL(self, _cmd, path, off, size, err) : nil;
    return BBFinishRead(r, path, "L.gd");
}

static void BBH_aL(id self, SEL _cmd, id path, id q, id blk) {
    BBLogReadPath(path, "L.async");
    id w = BBWrapBlk3(blk);
    if (gO_aL) gO_aL(self, _cmd, path, q, w ?: blk);
}

static void BBH_adL(id self, SEL _cmd, id path, BOOL sync, id q, id blk) {
    BBLogReadPath(path, "L.asyncS");
    id w = BBWrapBlk3(blk);
    if (gO_adL) gO_adL(self, _cmd, path, sync, q, w ?: blk);
}

static void BBH_aH(id self, SEL _cmd, id path, id q, id blk) {
    BBLogReadPath(path, "H.async");
    id w = BBWrapBlk3(blk);
    if (gO_aH) gO_aH(self, _cmd, path, q, w ?: blk);
}

static void BBH_adH(id self, SEL _cmd, id path, BOOL sync, id q, id blk) {
    BBLogReadPath(path, "H.asyncS");
    id w = BBWrapBlk3(blk);
    if (gO_adH) gO_adH(self, _cmd, path, sync, q, w ?: blk);
}

static void BBH_arH(id self, SEL _cmd, id rpath, id pagePath, BOOL sync, id q, id blk) {
    BBLogReadPath(rpath, "H.asyncR");
    BBLogReadPath(pagePath, "H.asyncP");
    id w = BBWrapBlk3(blk);
    if (gO_arH) gO_arH(self, _cmd, rpath, pagePath, sync, q, w ?: blk);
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
        [s appendFormat:@"BB v23 pid=%d up=%lds\n", getpid(), (long)(time(NULL) - gBBCtorTime)];
        [s appendString:@"hk "];
        @synchronized (gBBHookStat) {
            NSArray *keys = [gBBHookStat.allKeys sortedArrayUsingSelector:@selector(compare:)];
            for (NSString *k in keys) [s appendFormat:@"%@=%@ ", k, gBBHookStat[k]];
        }
        [s appendString:@"\n"];
        [s appendFormat:@"dirs=%d pkg=%d rep=%d mem=%d decN=%d readN=%d\n",
         (int)gBBDirs.count, gBBFoundPkg, gBBReplaced, gBBMemPatch, gBBDecN, gBBReadN];
        [s appendFormat:@"dec:%@\n", gBBLastDec];
        [s appendFormat:@"rd:%@\n", gBBLastRead];
        [s appendFormat:@"big:%@\n", gBBLastBig];
        if (gBBPkgList.count) {
            [s appendFormat:@"pkg:%@\n", [gBBPkgList componentsJoinedByString:@","]];
        }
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
        UILabel *l = [[UILabel alloc] initWithFrame:CGRectMake(3, 44, f.size.width - 6, 190)];
        l.numberOfLines = 0;
        l.lineBreakMode = NSLineBreakByCharWrapping;
        if (@available(iOS 13.0, *)) l.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightMedium];
        else l.font = [UIFont systemFontOfSize:10];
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
        gBBLogPath = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/banbypass.log"];
        gBBBackupPath = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/banbypass_orig_b8a4618.pkg"];
        NSBundle *b = [NSBundle mainBundle];
        NSString *rp = [b pathForResource:@"b8a4618_fix" ofType:@"pkg"];
        gBBPatched = [NSData dataWithContentsOfFile:rp options:0 error:nil];
        BBLog(@"==== BanBypass v23 loaded: pid=%d bundle=%@ ver=%@/%@ res=%@ bytes=%lu ====",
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
