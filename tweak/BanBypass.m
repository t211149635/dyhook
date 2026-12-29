// BanBypass.m — 《守了个桥》(appid tt818df7301e82d58b02) 封禁弹窗屏蔽（iOS 注入版）
//
// 背景：号1 被服务端封禁后，游戏 JS（game.js）里的 BanUI 会在进入游戏时弹
//   「您的账户涉及非法篡改游戏数据，已经封禁处理」并挡住游戏画面。
// 做法：安卓端已做好补丁包 b8a4618.pkg（TPKG 内 game.js 等长替换两处）：
//   P1 i.gmssbo6q=function(e){r.showUI({type:e})} -> 函数体改成 return;（BanUI 总入口失效）
//   P2 !e||"openid_ban"!=e.errmsg                -> !e||!0（上传返回 openid_ban 走正常分支）
// 本 dylib 在 App 运行时把沙盒里小游戏缓存的原包（按 md5 精确匹配）就地替换成
// 随 IPA 打包进来的补丁包 b8a4618_fix.pkg；若缓存里有已解包的明文 game.js 也做同样两处替换。
// 不联网、不动服务器、不改存档；只让本地加载的游戏 JS 不再弹封禁窗。
//
// 调试日志：<沙盒>/Documents/banbypass.log

#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonDigest.h>
#import <dispatch/dispatch.h>
#import <unistd.h>

#define BB_APPID      @"tt818df7301e82d58b02"
#define BB_ORIG_MD5   @"b8a46180db299ab2600d77aa5ba05fe2"
#define BB_PATCH_MD5  @"60311d48ff3b421de7f1b29bc32a12b7"
#define BB_ORIG_SIZE  10481328UL
#define BB_JS_SIZE    8943568UL

static NSData *gBBPatched = nil;
static NSString *gBBLogPath = nil;
static NSString *gBBBackupPath = nil;

static void BBLog(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[BanBypass] %@", msg);
    if (!gBBLogPath) return;
    NSString *line = [NSString stringWithFormat:@"[%@] %@\n", [NSDate date], msg];
    NSData *ld = [line dataUsingEncoding:NSUTF8StringEncoding];
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:gBBLogPath]) {
        [fm createFileAtPath:gBBLogPath contents:nil attributes:nil];
    }
    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:gBBLogPath];
    if (fh) {
        @try {
            [fh seekToEndOfFile];
            [fh writeData:ld];
        } @catch (NSException *e) { }
        [fh closeFile];
    }
}

static NSString *BBMD5Hex(NSData *d) {
    unsigned char out[CC_MD5_DIGEST_LENGTH];
    CC_MD5(d.bytes, (CC_LONG)d.length, out);
    NSMutableString *s = [NSMutableString stringWithCapacity:32];
    for (int i = 0; i < CC_MD5_DIGEST_LENGTH; i++) [s appendFormat:@"%02x", out[i]];
    return s;
}

// 把 data 里唯一一处 from 换成等长 to（找不到/长度不等返回 NO）
static BOOL BBReplaceEqualOnce(NSMutableData *data, NSData *from, NSData *to) {
    if (from.length == 0 || from.length != to.length) return NO;
    NSRange r = [data rangeOfData:from options:0 range:NSMakeRange(0, data.length)];
    if (r.location == NSNotFound) return NO;
    memcpy((uint8_t *)data.mutableBytes + r.location, to.bytes, to.length);
    return YES;
}

// 把整个文件内容就地改写为等长 data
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

// 处理单个缓存文件：完整 pkg（原 md5）→ 替换为补丁包；明文 game.js → 字符串替换
static void BBProcessFile(NSString *full, NSString *tid) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSDictionary *attr = [fm attributesOfItemAtPath:full error:nil];
    if (!attr) return;
    if (![attr[NSFileType] isEqual:NSFileTypeRegular]) return;
    unsigned long long size = [attr fileSize];
    NSString *ext = full.pathExtension.lowercaseString;

    if ([ext isEqualToString:@"pkg"]) {
        if (size != BB_ORIG_SIZE) {
            if (size > 200000ULL)
                BBLog(@"[%@] pkg(candidate) %@ size=%llu (不是已知版本，未处理)", tid, full, size);
            return;
        }
        NSData *cur = [NSData dataWithContentsOfFile:full options:0 error:nil];
        if (!cur || cur.length != BB_ORIG_SIZE) return;
        NSString *m = BBMD5Hex(cur);
        if ([m isEqualToString:BB_PATCH_MD5]) return;      // 已是补丁版
        if (![m isEqualToString:BB_ORIG_MD5]) {
            BBLog(@"[%@] pkg %@ md5=%s 不认识，跳过", tid, full, m.UTF8String);
            return;
        }
        // 首次替换前备份原包
        if (gBBBackupPath && ![fm fileExistsAtPath:gBBBackupPath]) {
            if ([cur writeToFile:gBBBackupPath atomically:YES])
                BBLog(@"[%@] 原包已备份 -> %@", tid, gBBBackupPath);
        }
        if (BBWriteInPlace(full, gBBPatched)) {
            NSString *m2 = BBMD5Hex([NSData dataWithContentsOfFile:full]);
            BBLog(@"[%@] ★ 已替换游戏包 -> %@ md5=%@ %@", tid, full, m2,
                  [m2 isEqualToString:BB_PATCH_MD5] ? @"OK" : @"FAIL");
        } else {
            BBLog(@"[%@] 替换失败 %@", tid, full);
        }
        return;
    }

    if ([ext isEqualToString:@"js"] && size == BB_JS_SIZE) {
        NSData *cur = [NSData dataWithContentsOfFile:full options:0 error:nil];
        if (!cur || cur.length != BB_JS_SIZE) return;
        NSMutableData *md = [cur mutableCopy];
        BOOL c1 = BBReplaceEqualOnce(md, BBBuildJSRepl1A(), BBBuildJSRepl1B());
        BOOL c2 = BBReplaceEqualOnce(md, BBBuildJSRepl2A(), BBBuildJSRepl2B());
        if (c1 || c2) {
            if (BBWriteInPlace(full, md))
                BBLog(@"[%@] ★ 已改写明文 game.js -> %@ (P1=%d P2=%d)", tid, full, c1, c2);
        }
    }
}

// 在 root 下按深度 BFS 找名字含 appid 的目录
static void BBFindAppidDirs(NSString *root, NSMutableArray *outDirs, int maxDepth, int maxVisited) {
    NSFileManager *fm = [NSFileManager defaultManager];
    static NSSet *skip = nil;
    if (!skip) {
        skip = [NSSet setWithArray:@[@"BDVideoCache", @"video", @"VideoCache", @"Music", @"Covers",
                                     @"covers", @"player", @"offline", @"image", @"images",
                                     @"image_cache", @"awemeCache", @"Video", @"music"]];
    }
    NSMutableArray *qDirs = [NSMutableArray arrayWithObject:root];
    NSMutableArray *qDepth = [NSMutableArray arrayWithObject:@0];
    int visited = 0;
    NSUInteger head = 0;
    while (head < qDirs.count && visited < maxVisited) {
        NSString *dir = qDirs[head];
        int depth = [qDepth[head] intValue];
        head++;
        if (depth > maxDepth) continue;
        visited++;
        NSArray *items = [fm contentsOfDirectoryAtPath:dir error:nil];
        for (NSString *name in items) {
            @autoreleasepool {
                if ([skip containsObject:name]) continue;
                NSString *full = [dir stringByAppendingPathComponent:name];
                NSDictionary *a = [fm attributesOfItemAtPath:full error:nil];
                if (![a[NSFileType] isEqual:NSFileTypeDirectory]) continue;
                if ([name rangeOfString:BB_APPID].location != NSNotFound) {
                    [outDirs addObject:full];
                    continue;   // 不在其中继续下钻，稍后单独枚举
                }
                if (depth < maxDepth) {
                    [qDirs addObject:full];
                    [qDepth addObject:@(depth + 1)];
                }
            }
        }
    }
}

static int BBScanOnce(int pass) {
    NSMutableArray *appidDirs = [NSMutableArray array];
    BBFindAppidDirs(NSHomeDirectory(), appidDirs, 9, 6000);
    if (appidDirs.count == 0) {
        if (pass == 1 || pass % 20 == 0) BBLog(@"pass %d: 暂无 appid 缓存目录（还没下载过小游戏？）", pass);
        return 0;
    }
    NSFileManager *fm = [NSFileManager defaultManager];
    int before = 0;
    for (NSString *ad in appidDirs) {
        if (pass == 1) BBLog(@"发现缓存目录: %@", ad);
        NSDirectoryEnumerator *en = [fm enumeratorAtPath:ad];
        for (NSString *rel in en) {
            @autoreleasepool {
                BBProcessFile([ad stringByAppendingPathComponent:rel], [ad lastPathComponent]);
                before++;
            }
        }
    }
    return before;
}

__attribute__((constructor)) static void BBInit(void) {
    @autoreleasepool {
        gBBLogPath = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/banbypass.log"];
        gBBBackupPath = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/banbypass_orig_b8a4618.pkg"];
        NSBundle *b = [NSBundle mainBundle];
        NSString *rp = [b pathForResource:@"b8a4618_fix" ofType:@"pkg"];
        if (!rp) rp = [b pathForResource:@"b8a4618_fix" ofType:@"pkg" inDirectory:@"."];
        gBBPatched = [NSData dataWithContentsOfFile:rp options:0 error:nil];
        BBLog(@"==== BanBypass loaded: pid=%d bundle=%@ resource=%@ bytes=%lu ====",
              getpid(), b.bundleIdentifier, rp.lastPathComponent, (unsigned long)gBBPatched.length);
        if (gBBPatched.length != BB_ORIG_SIZE) {
            BBLog(@"补丁包资源缺失或大小不符（%lu != %lu），BanBypass 停用",
                  (unsigned long)gBBPatched.length, (unsigned long)BB_ORIG_SIZE);
            gBBPatched = nil;
            return;
        }
        dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_LOW, 0), ^{
            @autoreleasepool {
                sleep(2);
                for (int i = 1; i <= 200; i++) {
                    @autoreleasepool {
                        int n = BBScanOnce(i);
                        if (i == 1 || (n > 0 && i <= 6))
                            BBLog(@"pass %d 扫描结束，遍历条目 %d", i, n);
                    }
                    sleep(i < 60 ? 3 : 30);
                }
            }
        });
    }
}
