#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <dlfcn.h>
#import <sys/stat.h>
#import <fcntl.h>
#import <unistd.h>
#import <stdarg.h>
#import <string.h>

#define NXS_VER "3.0"

typedef struct Il2CppDomain Il2CppDomain;
typedef struct Il2CppAssembly Il2CppAssembly;
typedef struct Il2CppImage Il2CppImage;
typedef struct Il2CppClass Il2CppClass;
typedef struct Il2CppType Il2CppType;
typedef struct MethodInfo MethodInfo;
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
static BOOL gResolverDone = NO;

static void say(NSString *s);
static void rawlog(const char *fmt, ...);
static void toggleMenu(void);
static void runResolver(void);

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
    [[NSFileManager defaultManager] createDirectoryAtPath:gDummyDir withIntermediateDirectories:YES attributes:nil error:NULL];
    say(@"scd pronto");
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
            if (r2 >= 0) return r2;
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
            if (r2 >= 0) return r2;
        }
    }
    return r;
}

static int repl_access(const char *p, int m) {
    int (*fn)(const char *, int) = (int (*)(const char *, int))g_ipo[4].orig;
    if (!fn) return -1;
    int r = fn(p, m);
    if (r < 0 && nxsMissing(p) && dummyFor(p)) return 0;
    return r;
}

static int repl_faccessat(int d, const char *p, int m, int fl) {
    int (*fn)(int, const char *, int, int) = (int (*)(int, const char *, int, int))g_ipo[5].orig;
    if (!fn) return -1;
    int r = fn(d, p, m, fl);
    if (r < 0 && nxsMissing(p) && dummyFor(p)) return 0;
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
        return 0;
    }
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
    }
    return r;
}

@interface Nxs : NSObject
@end

@implementation Nxs
+ (instancetype)shared { static Nxs *s = nil; if (!s) s = [Nxs new]; return s; }
- (void)onTap:(UITapGestureRecognizer *)g { toggleMenu(); }
- (void)onClose:(id)s { toggleMenu(); }
- (void)onRes:(id)s { gResolverDone = NO; runResolver(); }
@end

static int kw(const char *s) {
    if (!s) return 0;
    if (strstr(s, "HeadShot") || strstr(s, "Headshot")) return 1;
    if (strstr(s, "BodyPart")) return 1;
    if (strstr(s, "Neck")) return 1;
    if (strstr(s, "HitBox") || strstr(s, "Hitbox")) return 1;
    if (strstr(s, "HitPart")) return 1;
    if (strstr(s, "Bone")) return 1;
    return 0;
}

static void runResolver(void) {
    if (gResolverDone) return;
    gResolverDone = YES;
    dispatch_async(dispatch_get_global_queue(0, 0), ^{
        NSString *up = [[[NSBundle mainBundle] bundlePath]
            stringByAppendingPathComponent:@"Frameworks/UnityFramework.framework/UnityFramework"];
        void *h = dlopen(up.UTF8String, RTLD_NOW);
        if (!h) { say(@"res: dlopen falhou"); return; }

        Il2CppDomain *(*f_dom)(void) = dlsym(h, "il2cpp_domain_get");
        const Il2CppAssembly **(*f_asms)(const Il2CppDomain *, size_t *) =
            dlsym(h, "il2cpp_domain_get_assemblies");
        const Il2CppImage *(*f_img)(const Il2CppAssembly *) = dlsym(h, "il2cpp_assembly_get_image");
        const char *(*f_imgname)(const Il2CppImage *) = dlsym(h, "il2cpp_image_get_name");
        size_t (*f_cc)(const Il2CppImage *) = dlsym(h, "il2cpp_image_get_class_count");
        Il2CppClass *(*f_cl)(const Il2CppImage *, size_t) = dlsym(h, "il2cpp_image_get_class");
        const char *(*f_cn)(Il2CppClass *) = dlsym(h, "il2cpp_class_get_name");
        const char *(*f_cns)(Il2CppClass *) = dlsym(h, "il2cpp_class_get_namespace");
        const MethodInfo *(*f_ms)(Il2CppClass *, void **) = dlsym(h, "il2cpp_class_get_methods");
        const char *(*f_mn)(const MethodInfo *) = dlsym(h, "il2cpp_method_get_name");
        uint32_t (*f_pc)(const MethodInfo *) = dlsym(h, "il2cpp_method_get_param_count");
        const Il2CppType *(*f_pt)(const MethodInfo *, uint32_t) = dlsym(h, "il2cpp_method_get_param");
        char *(*f_tn)(const Il2CppType *) = dlsym(h, "il2cpp_type_get_name");

        if (!f_dom || !f_asms || !f_img || !f_cc || !f_cl || !f_cn || !f_ms || !f_mn) {
            say(@"res: simbolos ausentes");
            return;
        }
        Il2CppDomain *dom = f_dom();
        size_t n = 0;
        const Il2CppAssembly **asms = f_asms(dom, &n);
        say([NSString stringWithFormat:@"res inicio asm=%zu", n]);
        int lines = 0;
        for (size_t a = 0; a < n && lines < 3000; a++) {
            const Il2CppImage *im = f_img(asms[a]);
            if (!im) continue;
            const char *imn = f_imgname ? f_imgname(im) : "?";
            size_t cc = f_cc(im);
            for (size_t c = 0; c < cc && lines < 3000; c++) {
                Il2CppClass *cl = f_cl(im, c);
                if (!cl) continue;
                const char *cn = f_cn(cl);
                const char *cns = f_cns ? f_cns(cl) : "";
                int clsHit = kw(cn);
                void *it = NULL;
                const MethodInfo *m;
                while ((m = f_ms(cl, &it))) {
                    const char *mn = f_mn(m);
                    if (!clsHit && !kw(mn)) continue;
                    char params[256];
                    params[0] = 0;
                    uint32_t pc = f_pc ? f_pc(m) : 0;
                    for (uint32_t k = 0; k < pc && k < 6; k++) {
                        const Il2CppType *pt = f_pt ? f_pt(m, k) : NULL;
                        char *tn = (pt && f_tn) ? f_tn(pt) : NULL;
                        strncat(params, tn ? tn : "?", sizeof(params) - strlen(params) - 2);
                        if (k + 1 < pc) strncat(params, ",", sizeof(params) - strlen(params) - 2);
                    }
                    void *ptr = *(void **)m;
                    rawlog("RES %s %s%s::%s(%s) -> %p\n", imn,
                           cns && cns[0] ? cns : "", cns && cns[0] ? "." : "",
                           cn, mn, params, ptr);
                    lines++;
                    if (lines >= 3000) break;
                }
            }
        }
        say([NSString stringWithFormat:@"res fim %d linhas", lines]);
    });
}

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
    gStatus.text = [NSString stringWithFormat:@"asm: %d  bypass: on", gAssemblies];
    [gPanel addSubview:gStatus];

    UIButton *r = [UIButton buttonWithType:UIButtonTypeSystem];
    r.frame = CGRectMake(16, 70, 160, 34);
    [r setTitle:@"RESOLVER" forState:UIControlStateNormal];
    r.titleLabel.font = [UIFont monospacedSystemFontOfSize:13 weight:UIFontWeightBold];
    [r setBackgroundColor:[UIColor colorWithRed:0.15 green:0.5 blue:0.28 alpha:1]];
    r.layer.cornerRadius = 8;
    [r addTarget:Nxs.shared action:@selector(onRes:) forControlEvents:UIControlEventTouchUpInside];
    [gPanel addSubview:r];

    UILabel *ph = [[UILabel alloc] initWithFrame:CGRectMake(16, 116, w - 32, 40)];
    ph.text = @"v3.0: mapa de metodos BodyPart/Neck";
    ph.textColor = [UIColor colorWithWhite:0.55 alpha:1];
    ph.font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightRegular];
    ph.numberOfLines = 2;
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
        } else {
            [UIView animateWithDuration:0.15 animations:^{ gPanel.alpha = 0; }
                             completion:^(BOOL f){ gPanel.hidden = YES; }];
        }
    });
}

static void attachToGame(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gAttached) return;
        if (gTries++ > 60) return;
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
    });
}

static void probeIl2cpp(void) {
    NSString *p = [[[NSBundle mainBundle] bundlePath]
        stringByAppendingPathComponent:@"Frameworks/UnityFramework.framework/UnityFramework"];
    void *h = dlopen(p.UTF8String, RTLD_NOW);
    if (!h) { return; }
    void *sym = dlsym(h, "il2cpp_domain_get");
    if (!sym) { return; }
    typedef Il2CppDomain *(*FnDomain)(void);
    Il2CppDomain *dom = ((FnDomain)sym)();
    void *sym2 = dlsym(h, "il2cpp_domain_get_assemblies");
    if (sym2) {
        typedef size_t (*FnAsm)(const Il2CppDomain *, size_t *);
        size_t n = 0;
        ((FnAsm)sym2)(dom, &n);
        gAssemblies = (int)n;
        say([NSString stringWithFormat:@"il2cpp ok asm=%zu", n]);
    }
}

static void retryProbe(void) {
    if (gTries > 80) return;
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
        say([NSString stringWithFormat:@"NEXUS v%s", NXS_VER]);
        nxsPrep();
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            attachToGame();
            retryProbe();
        });
    });
}
