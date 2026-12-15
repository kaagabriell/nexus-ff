#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <dlfcn.h>
#import <sys/stat.h>
#import <fcntl.h>
#import <unistd.h>
#import <stdarg.h>
#import <string.h>

#define NXS_VER "2.2"

typedef struct Il2CppDomain Il2CppDomain;
typedef struct { void *rep; void *orig; } nxs_ipo;

extern CFTypeRef SecTaskCopyValueForEntitlement(void *task, CFStringRef key, CFErrorRef **err);
extern CFStringRef SecTaskCopySigningIdentifier(void *task, CFErrorRef **err);
extern int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);

static NSString *gLogPath = nil;
static NSString *gDummyDir = nil;
static int gFd = -1;
static __thread int gIn = 0;
static UIView *gHost = nil;
static UIView *gPanel = nil;
static UILabel *gStatus = nil;
static int gTries = 0;
static int gAssemblies = -1;
static BOOL gAttached = NO;

static void say(NSString *s);
static void rawlog(const char *fmt, ...);
static void toggleMenu(void);

static CFTypeRef repl_STCVFE(void *task, CFStringRef key, CFErrorRef **err);
static CFStringRef repl_STCSI(void *task, CFErrorRef **err);
static int repl_open(const char *p, int f, ...);
static int repl_openat(int d, const char *p, int f, ...);
static int repl_access(const char *p, int m);
static int repl_faccessat(int d, const char *p, int m, int fl);
static int repl_stat(const char *p, struct stat *st);
static int repl_lstat(const char *p, struct stat *st);
static int repl_csops(pid_t pid, unsigned int op, void *buf, size_t len);

__attribute__((used, section("__DATA,__interpose")))
static nxs_ipo g_ipo[] = {
    { (void *)repl_STCVFE, (void *)SecTaskCopyValueForEntitlement },
    { (void *)repl_STCSI, (void *)SecTaskCopySigningIdentifier },
    { (void *)repl_open, (void *)open },
    { (void *)repl_openat, (void *)openat },
    { (void *)repl_access, (void *)access },
    { (void *)repl_faccessat, (void *)faccessat },
    { (void *)repl_stat, (void *)stat },
    { (void *)repl_lstat, (void *)lstat },
    { (void *)repl_csops, (void *)csops },
};

static void rawlog(const char *fmt, ...) {
    if (gFd < 0 || gIn) return;
    gIn = 1;
    char b[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    if (n > 0) {
        if (n > (int)sizeof(b)) n = (int)sizeof(b);
        write(gFd, b, n);
    }
    gIn = 0;
}

static void say(NSString *s) { rawlog("%s\n", s.UTF8String); }

static int interesting(const char *p) {
    if (!p) return 0;
    if (strstr(p, "FreeFire.app")) return 1;
    if (strstr(p, "nexus.log")) return 1;
    return 0;
}

static int nxsMissing(const char *p) {
    if (!p) return 0;
    if (strstr(p, "/SC_Info/")) return 1;
    if (strstr(p, "/freefireth")) return 1;
    if (strstr(p, "CrackerXI")) return 1;
    if (strstr(p, "MDConfig.plist")) return 1;
    if (strstr(p, "SignedByEsign")) return 1;
    if (strstr(p, "SignByEsign")) return 1;
    if (strstr(p, "BroAreYouRetarded")) return 1;
    return 0;
}

static NSString *dummyFor(const char *p) {
    if (!gDummyDir || !p) return nil;
    const char *b = strrchr(p, '/');
    if (!b) return nil;
    NSString *f = [gDummyDir stringByAppendingPathComponent:[NSString stringWithUTF8String:b + 1]];
    if ([[NSFileManager defaultManager] fileExistsAtPath:f]) return f;
    return nil;
}

static void nxsPrep(void) {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    gDummyDir = [docs stringByAppendingPathComponent:@"scd"];
    NSFileManager *fm = [NSFileManager defaultManager];
    [fm createDirectoryAtPath:gDummyDir withIntermediateDirectories:YES attributes:nil error:NULL];
    NSArray *names = @[ @"FreeFire.sinf", @"FreeFire.supf", @"FreeFire.supp", @"Manifest.plist",
                        @"FreeFireMAX.sinf", @"FreeFireMAX.supf", @"freefireth.supp", @"freefiremax.supp",
                        @"freefireth", @"CrackerXI", @"MDConfig.plist", @"SignedByEsign",
                        @"SignByEsign", @"BroAreYouRetarded.dylib" ];
    int made = 0;
    for (NSString *n in names) {
        NSString *fp = [gDummyDir stringByAppendingPathComponent:n];
        if ([fm fileExistsAtPath:fp]) continue;
        NSMutableData *d = [NSMutableData dataWithLength:256];
        if ([n hasSuffix:@".sinf"]) {
            d = [NSMutableData dataWithLength:768];
            uint8_t *b = d.mutableBytes;
            b[2] = 3;
            memcpy(b + 4, "sinf", 4);
        } else if ([n hasSuffix:@".plist"]) {
            NSString *x = @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict/></plist>\n";
            d = [[x dataUsingEncoding:NSUTF8StringEncoding] mutableCopy];
        }
        if ([d writeToFile:fp atomically:NO]) made++;
    }
    say([NSString stringWithFormat:@"scd: %d novos", made]);
    for (NSString *n in names) {
        NSString *fp = [gDummyDir stringByAppendingPathComponent:n];
        NSDictionary *a = [fm attributesOfItemAtPath:fp error:NULL];
        say([NSString stringWithFormat:@"scd %@ %llu", n, a ? [a fileSize] : 0ULL]);
    }
}

static CFTypeRef repl_STCVFE(void *task, CFStringRef key, CFErrorRef **err) {
    NSString *k = key ? (__bridge NSString *)key : @"(nil)";
    CFTypeRef r = NULL;
    if (key) {
        if ([k isEqualToString:@"application-identifier"])
            r = CFBridgingRetain(@"98573T3W6L.com.dts.freefireth");
        else if ([k isEqualToString:@"com.apple.developer.team-identifier"])
            r = CFBridgingRetain(@"98573T3W6L");
        else if ([k isEqualToString:@"get-task-allow"])
            r = CFBridgingRetain(@NO);
        else if ([k isEqualToString:@"com.apple.security.application-groups"])
            r = CFBridgingRetain(@[@"group.freefire"]);
        else if ([k isEqualToString:@"aps-environment"])
            r = CFBridgingRetain(@"production");
        else if ([k isEqualToString:@"com.apple.developer.associated-domains"])
            r = CFBridgingRetain(@[@"applinks:game.ff.garena.com"]);
    }
    if (!r) {
        CFTypeRef (*fn)(void *, CFStringRef, CFErrorRef **) =
            (CFTypeRef (*)(void *, CFStringRef, CFErrorRef **))g_ipo[0].orig;
        if (fn) r = fn(task, key, err);
    }
    rawlog("STCVFE %s -> %s\n", k.UTF8String, r ? "valor" : "nil");
    return r;
}

static CFStringRef repl_STCSI(void *task, CFErrorRef **err) {
    rawlog("STCSI -> com.dts.freefireth\n");
    return (CFStringRef)CFBridgingRetain(@"com.dts.freefireth");
}

static int repl_open(const char *p, int f, ...) {
    mode_t m = 0;
    if (f & O_CREAT) {
        va_list ap;
        va_start(ap, f);
        m = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    int (*fn)(const char *, int, ...) = (int (*)(const char *, int, ...))g_ipo[2].orig;
    if (!fn) return -1;
    int r = fn(p, f, m);
    if (r < 0 && nxsMissing(p)) {
        NSString *d = dummyFor(p);
        if (d) {
            int r2 = fn(d.UTF8String, f, m);
            rawlog("SPOOF open %d %s\n", r2, p);
            if (r2 >= 0) return r2;
        } else {
            rawlog("SPOOF open sem dummy %s\n", p);
        }
    }
    if (interesting(p)) rawlog("open %d %s\n", r, p);
    return r;
}

static int repl_openat(int d, const char *p, int f, ...) {
    mode_t m = 0;
    if (f & O_CREAT) {
        va_list ap;
        va_start(ap, f);
        m = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    int (*fn)(int, const char *, int, ...) = (int (*)(int, const char *, int, ...))g_ipo[3].orig;
    if (!fn) return -1;
    int r = fn(d, p, f, m);
    if (r < 0 && nxsMissing(p)) {
        NSString *dd = dummyFor(p);
        if (dd) {
            int r2 = fn(AT_FDCWD, dd.UTF8String, f, m);
            rawlog("SPOOF openat %d %s\n", r2, p);
            if (r2 >= 0) return r2;
        }
    }
    if (interesting(p)) rawlog("openat %d %s\n", r, p);
    return r;
}

static int repl_access(const char *p, int m) {
    int (*fn)(const char *, int) = (int (*)(const char *, int))g_ipo[4].orig;
    if (!fn) return -1;
    int r = fn(p, m);
    if (r < 0 && nxsMissing(p) && dummyFor(p)) {
        rawlog("SPOOF access %s\n", p);
        return 0;
    }
    if (interesting(p)) rawlog("access %d %s\n", r, p);
    return r;
}

static int repl_faccessat(int d, const char *p, int m, int fl) {
    int (*fn)(int, const char *, int, int) = (int (*)(int, const char *, int, int))g_ipo[5].orig;
    if (!fn) return -1;
    int r = fn(d, p, m, fl);
    if (r < 0 && nxsMissing(p) && dummyFor(p)) {
        rawlog("SPOOF faccessat %s\n", p);
        return 0;
    }
    if (interesting(p)) rawlog("faccessat %d %s\n", r, p);
    return r;
}

static int spoofStat(const char *p, struct stat *st, int idx) {
    int (*fn)(const char *, struct stat *) = (int (*)(const char *, struct stat *))g_ipo[idx].orig;
    if (!fn) return -1;
    int r = fn(p, st);
    if (r < 0 && nxsMissing(p) && st && dummyFor(p)) {
        memset(st, 0, sizeof(*st));
        st->st_mode = S_IFREG | 0444;
        st->st_size = 768;
        st->st_nlink = 1;
        rawlog("SPOOF stat %s\n", p);
        return 0;
    }
    if (interesting(p)) rawlog("stat %d %s\n", r, p);
    return r;
}

static int repl_stat(const char *p, struct stat *st) { return spoofStat(p, st, 6); }
static int repl_lstat(const char *p, struct stat *st) { return spoofStat(p, st, 7); }

static int repl_csops(pid_t pid, unsigned int op, void *buf, size_t len) {
    int (*fn)(pid_t, unsigned int, void *, size_t) =
        (int (*)(pid_t, unsigned int, void *, size_t))g_ipo[8].orig;
    if (!fn) return -1;
    int r = fn(pid, op, buf, len);
    if (r == 0 && op == 0 && buf && len >= 4) {
        uint32_t f = *(uint32_t *)buf;
        uint32_t n = f & ~0x4u & ~0x2u;
        *(uint32_t *)buf = n;
        rawlog("csops status 0x%x -> 0x%x\n", f, n);
    } else {
        rawlog("csops 0x%x -> %d\n", op, r);
    }
    return r;
}

@interface Nxs : NSObject
@end

@implementation Nxs
+ (instancetype)shared { static Nxs *s = nil; if (!s) s = [Nxs new]; return s; }
- (void)onTap:(UITapGestureRecognizer *)g { toggleMenu(); }
- (void)onClose:(id)s { toggleMenu(); }
@end

static void buildPanel(void) {
    if (gPanel || !gHost) return;
    CGRect b = gHost.bounds;
    CGFloat w = b.size.width * 0.72;
    CGFloat h = b.size.height * 0.80;
    gPanel = [[UIView alloc] initWithFrame:CGRectMake((b.size.width - w) / 2, (b.size.height - h) / 2, w, h)];
    gPanel.backgroundColor = [UIColor colorWithWhite:0.06 alpha:0.94];
    gPanel.layer.cornerRadius = 14;
    gPanel.layer.borderWidth = 1;
    gPanel.layer.borderColor = [UIColor colorWithRed:0.25 green:0.95 blue:0.5 alpha:0.5].CGColor;

    UILabel *t = [[UILabel alloc] initWithFrame:CGRectMake(16, 10, w - 60, 28)];
    t.text = @"NEXUS " NXS_VER;
    t.textColor = [UIColor colorWithRed:0.3 green:0.95 blue:0.5 alpha:1];
    t.font = [UIFont monospacedSystemFontOfSize:20 weight:UIFontWeightBold];
    [gPanel addSubview:t];

    UIButton *x = [UIButton buttonWithType:UIButtonTypeSystem];
    x.frame = CGRectMake(w - 46, 8, 38, 32);
    [x setTitle:@"X" forState:UIControlStateNormal];
    x.titleLabel.font = [UIFont monospacedSystemFontOfSize:18 weight:UIFontWeightBold];
    [x addTarget:Nxs.shared action:@selector(onClose:) forControlEvents:UIControlEventTouchUpInside];
    [gPanel addSubview:x];

    gStatus = [[UILabel alloc] initWithFrame:CGRectMake(16, 40, w - 32, 20)];
    gStatus.textColor = [UIColor colorWithWhite:0.7 alpha:1];
    gStatus.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    gStatus.text = [NSString stringWithFormat:@"asm: %d  csflags: off  scd: real", gAssemblies];
    [gPanel addSubview:gStatus];

    UIView *line = [[UIView alloc] initWithFrame:CGRectMake(16, 66, w - 32, 1)];
    line.backgroundColor = [UIColor colorWithWhite:1 alpha:0.15];
    [gPanel addSubview:line];

    UILabel *ph = [[UILabel alloc] initWithFrame:CGRectMake(16, 80, w - 32, 40)];
    ph.text = @"v2.2: csops mascarado + SC_Info real";
    ph.textColor = [UIColor colorWithWhite:0.55 alpha:1];
    ph.font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightRegular];
    [gPanel addSubview:ph];

    gPanel.alpha = 0;
    gPanel.hidden = YES;
    [gHost addSubview:gPanel];
}

static void toggleMenu(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!gHost) return;
        buildPanel();
        if (!gPanel) return;
        if (gPanel.hidden) {
            gPanel.hidden = NO;
            [UIView animateWithDuration:0.15 animations:^{ gPanel.alpha = 1; }];
            say(@"menu aberto");
        } else {
            [UIView animateWithDuration:0.15 animations:^{ gPanel.alpha = 0; }
                             completion:^(BOOL f){ gPanel.hidden = YES; }];
            say(@"menu fechado");
        }
    });
}

static void attachToGame(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gAttached) return;
        if (gTries++ > 60) { say(@"desisti de anexar"); return; }
        UIWindow *w = UIApplication.sharedApplication.keyWindow;
        UIView *v = w.rootViewController.view;
        if (!v) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{ attachToGame(); });
            return;
        }
        gHost = v;
        UITapGestureRecognizer *g = [[UITapGestureRecognizer alloc]
            initWithTarget:Nxs.shared action:@selector(onTap:)];
        g.numberOfTouchesRequired = 3;
        g.numberOfTapsRequired = 1;
        g.cancelsTouchesInView = NO;
        [gHost addGestureRecognizer:g];
        gAttached = YES;
        say(@"gesto 3 dedos instalado");
    });
}

static void probeIl2cpp(void) {
    NSString *p = [[[NSBundle mainBundle] bundlePath]
        stringByAppendingPathComponent:@"Frameworks/UnityFramework.framework/UnityFramework"];
    void *h = dlopen(p.UTF8String, RTLD_NOW);
    if (!h) { say([NSString stringWithFormat:@"dlopen falhou: %s", dlerror()]); return; }
    void *sym = dlsym(h, "il2cpp_domain_get");
    if (!sym) { say(@"sem il2cpp_domain_get"); return; }
    typedef Il2CppDomain *(*FnDomain)(void);
    Il2CppDomain *dom = ((FnDomain)sym)();
    say([NSString stringWithFormat:@"il2cpp ok dom=%p", dom]);
    void *sym2 = dlsym(h, "il2cpp_domain_get_assemblies");
    if (sym2) {
        typedef size_t (*FnAsm)(const Il2CppDomain *, size_t *);
        size_t n = 0;
        ((FnAsm)sym2)(dom, &n);
        gAssemblies = (int)n;
        say([NSString stringWithFormat:@"assemblies=%zu", n]);
    }
}

static void retryProbe(void) {
    if (gTries > 80) { say(@"desisti do il2cpp"); return; }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        probeIl2cpp();
        if (gAssemblies < 0) retryProbe();
    });
}

__attribute__((constructor)) static void entry(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        gLogPath = [docs stringByAppendingPathComponent:@"nexus.log"];
        gFd = open(gLogPath.UTF8String, O_WRONLY | O_CREAT | O_APPEND, 0644);
        say([NSString stringWithFormat:@"NEXUS v%s csops+scd", NXS_VER]);
        nxsPrep();
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            attachToGame();
            retryProbe();
        });
    });
}
