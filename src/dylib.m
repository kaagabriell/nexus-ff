// NEXUS v4.2
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <mach/mach.h>
#import <libkern/OSCacheControl.h>
#import <sys/mman.h>
#import <sys/stat.h>
#import <fcntl.h>
#import <unistd.h>
#import <stdarg.h>
#import <string.h>
#import <stdlib.h>
#import <dirent.h>

#define NXS_VER "4.2"
#define UFSPAN  0x80000000ULL
#define TAB_W   54
#define TAB_H   26
#define PAN_W   176
#define PAN_H   214

static int g_on = 1;
static UIView *g_panel;
static UILabel *g_stat;
static char g_scd[512];
static int g_hits = 0;

static void nxs_log(const char *fmt, ...) {
    va_list a; va_start(a, fmt);
    char buf[400]; vsnprintf(buf, sizeof buf, fmt, a); va_end(a);
    NSString *p = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/nexus.log"];
    FILE *f = fopen([p UTF8String], "a");
    if (!f) return;
    fprintf(f, "%s\n", buf);
    fclose(f);
}

static void ui_status(const char *fmt, ...) {
    va_list a; va_start(a, fmt);
    char buf[160]; vsnprintf(buf, sizeof buf, fmt, a); va_end(a);
    if (g_stat) g_stat.text = [NSString stringWithUTF8String:buf];
}

static int cnt(const char *d) {
    DIR *p = opendir(d);
    if (!p) return -1;
    int n = 0;
    struct dirent *e;
    while ((e = readdir(p))) {
        if (e->d_name[0] == '.') continue;
        n++;
    }
    closedir(p);
    return n;
}

static void log_prov(void) {
    char p[600];
    snprintf(p, sizeof p, "%s/embedded.mobileprovision",
             [[[NSBundle mainBundle] bundlePath] UTF8String]);
    FILE *f = fopen(p, "rb");
    if (!f) { nxs_log("prov MISS"); return; }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    nxs_log("prov sz=%ld", sz);
    if (sz <= 0 || sz > 1048576) { fclose(f); return; }
    char *b = malloc((size_t)sz + 1);
    if (!b) { fclose(f); return; }
    size_t r = fread(b, 1, (size_t)sz, f);
    fclose(f);
    b[r] = 0;
    char *t = strstr(b, "TeamIdentifier");
    if (t) nxs_log("prov team %.60s", t + 14);
    else nxs_log("prov sem team");
    char *e = strstr(b, "ExpirationDate");
    if (e) nxs_log("prov exp %.30s", e + 16);
    free(b);
}

// ---------------- SC_Info / integrity spoof ----------------

static int (*o_open)(const char *, int, ...);
static int (*o_openat)(int, const char *, int, ...);
static int (*o_access)(const char *, int);
static int (*o_faccessat)(int, const char *, int, int);
static int (*o_stat)(const char *, struct stat *);
static int (*o_lstat)(const char *, struct stat *);
static int (*o_csops)(pid_t, unsigned int, void *, size_t);

#define CS_OPS_STATUS       0
#define CS_GET_TASK_ALLOW   0x9
#define CS_ADHOC            0x2

static const char *g_probes[] = {
    "SC_Info", "SignedByEsign", "CrackerXI", "MDConfig.plist",
    "_TrollStore", "BroAreYouRetarded.dylib", "_CodeSignature/CodeResources", NULL
};

static char g_dum[1024];

static const char *dummyFor(const char *path) {
    if (!g_on || !path || !o_access) return NULL;
    const char *app = strstr(path, "FreeFire.app/");
    if (!app) return NULL;
    const char *rel = app + 13;
    int hit = 0;
    for (int i = 0; g_probes[i]; i++) {
        if (strstr(rel, g_probes[i])) { hit = 1; break; }
    }
    if (!hit) return NULL;
    const char *b = strrchr(rel, '/');
    b = b ? b + 1 : rel;
    snprintf(g_dum, sizeof g_dum, "%s/%s", g_scd, b);
    if (o_access(g_dum, F_OK) == 0) {
        if (g_hits < 40) { g_hits++; nxs_log("hit %s", b); }
        return g_dum;
    }
    snprintf(g_dum, sizeof g_dum, "%s/Documents/scd/%s",
             [NSHomeDirectory() UTF8String], b);
    if (o_access(g_dum, F_OK) == 0) {
        if (g_hits < 40) { g_hits++; nxs_log("hitD %s", b); }
        return g_dum;
    }
    return NULL;
}

static int nxs_open(const char *p, int fl, ...) {
    mode_t md = 0;
    if (fl & O_CREAT) { va_list a; va_start(a, fl); md = va_arg(a, int); va_end(a); }
    if (!o_open) return -1;
    const char *d = dummyFor(p);
    if (d) {
        int r = o_open(d, fl & ~O_CREAT, md);
        if (r >= 0) return r;
    }
    return o_open(p, fl, md);
}

static int nxs_openat(int fd, const char *p, int fl, ...) {
    mode_t md = 0;
    if (fl & O_CREAT) { va_list a; va_start(a, fl); md = va_arg(a, int); va_end(a); }
    if (!o_openat) return -1;
    const char *d = dummyFor(p);
    if (d) {
        int r = o_open(d, fl & ~O_CREAT, md);
        if (r >= 0) return r;
    }
    return o_openat(fd, p, fl, md);
}

static int nxs_access(const char *p, int m) {
    const char *d = dummyFor(p);
    if (d) return 0;
    return o_access ? o_access(p, m) : -1;
}

static int nxs_faccessat(int fd, const char *p, int m, int fl) {
    const char *d = dummyFor(p);
    if (d) return 0;
    return o_faccessat ? o_faccessat(fd, p, m, fl) : -1;
}

static int nxs_stat(const char *p, struct stat *st) {
    const char *d = dummyFor(p);
    if (d) return o_stat ? o_stat(d, st) : -1;
    return o_stat ? o_stat(p, st) : -1;
}

static int nxs_lstat(const char *p, struct stat *st) {
    const char *d = dummyFor(p);
    if (d) return o_stat ? o_stat(d, st) : -1;
    return o_lstat ? o_lstat(p, st) : -1;
}

static int nxs_csops(pid_t pid, unsigned int op, void *buf, size_t sz) {
    int r = o_csops ? o_csops(pid, op, buf, sz) : -1;
    if (r == 0 && buf) {
        if (op == CS_GET_TASK_ALLOW && sz >= 4) {
            *(uint32_t *)buf = 1;
            nxs_log("csops allow=1");
        } else if (op == CS_OPS_STATUS && sz >= 4) {
            uint32_t *s = (uint32_t *)buf;
            *s &= ~CS_ADHOC;
            *s |= CS_GET_TASK_ALLOW;
            nxs_log("csops status=%08x", *s);
        }
    }
    return r;
}

__attribute__((used, section("__DATA,__interpose")))
static const struct { const void *r; const void *o; } nxs_ipo[] = {
    {(const void *)nxs_open,      (const void *)&o_open},
    {(const void *)nxs_openat,    (const void *)&o_openat},
    {(const void *)nxs_access,    (const void *)&o_access},
    {(const void *)nxs_faccessat, (const void *)&o_faccessat},
    {(const void *)nxs_stat,      (const void *)&o_stat},
    {(const void *)nxs_lstat,     (const void *)&o_lstat},
    {(const void *)nxs_csops,     (const void *)&o_csops},
};

// ---------------- il2cpp por dlsym ----------------

static void *(*f_domain_get)(void);
static void **(*f_domain_get_assemblies)(void *, size_t *);
static void *(*f_assembly_get_image)(void *);
static const char *(*f_image_get_name)(void *);
static size_t (*f_image_get_class_count)(void *);
static void *(*f_image_get_class)(void *, size_t);
static const char *(*f_class_get_name)(void *);
static void *(*f_class_get_methods)(void *, void **);
static const char *(*f_method_get_name)(void *);

static int syms(void) {
    int miss = 0;
    struct { const char *n; void **p; } t[] = {
        {"il2cpp_domain_get",              (void **)&f_domain_get},
        {"il2cpp_domain_get_assemblies",   (void **)&f_domain_get_assemblies},
        {"il2cpp_assembly_get_image",      (void **)&f_assembly_get_image},
        {"il2cpp_image_get_name",          (void **)&f_image_get_name},
        {"il2cpp_image_get_class_count",   (void **)&f_image_get_class_count},
        {"il2cpp_image_get_class",         (void **)&f_image_get_class},
        {"il2cpp_class_get_name",          (void **)&f_class_get_name},
        {"il2cpp_class_get_methods",       (void **)&f_class_get_methods},
        {"il2cpp_method_get_name",         (void **)&f_method_get_name},
    };
    for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
        *t[i].p = dlsym(RTLD_DEFAULT, t[i].n);
        nxs_log("SYM %s %s", t[i].n, *t[i].p ? "ok" : "MISS");
        if (!*t[i].p && strcmp(t[i].n, "il2cpp_method_get_name") != 0) miss++;
    }
    return miss;
}

static const char *mi_name(void *m) {
    if (f_method_get_name) return f_method_get_name(m);
    return *(const char **)((char *)m + 0x10);
}

static void *g_mi_hs, *g_mi_find, *g_mi_neck, *g_mi_nohs;
static uintptr_t g_off[8][128];
static int g_nd[8], g_inr[8], g_total;
static uintptr_t g_ufbase;
static int g_best = -1;

static int kw(const char *s) {
    static const char *k[] = {"HeadShot", "BodyPart", "Neck", "HitBox", "HitPart", "Bone", NULL};
    for (int i = 0; k[i]; i++) if (strstr(s, k[i])) return 1;
    return 0;
}

static void do_scan(void) {
    memset(g_off, 0, sizeof g_off);
    memset(g_nd, 0, sizeof g_nd);
    memset(g_inr, 0, sizeof g_inr);
    g_total = 0;
    g_best = -1;
    ui_status("syms...");
    if (syms() > 0) { nxs_log("syms insuf"); ui_status("syms insuf"); return; }
    Dl_info di;
    if (f_domain_get && dladdr((void *)f_domain_get, &di)) g_ufbase = (uintptr_t)di.dli_fbase;
    nxs_log("BASE ufw=%p span=%llx", (void *)g_ufbase, UFSPAN);
    void *dom = f_domain_get();
    if (!dom) { nxs_log("res dom null"); ui_status("dom null"); return; }
    size_t n = 0;
    void **asms = f_domain_get_assemblies(dom, &n);
    nxs_log("res inicio asm=%zu", n);
    ui_status("asm=%zu", n);
    for (size_t i = 0; i < n; i++) {
        void *img = f_assembly_get_image(asms[i]);
        if (!img) continue;
        const char *iname = f_image_get_name ? f_image_get_name(img) : "?";
        if (!iname) iname = "?";
        size_t cc = f_image_get_class_count(img);
        for (size_t c = 0; c < cc; c++) {
            void *k = f_image_get_class(img, c);
            if (!k) continue;
            const char *kn = f_class_get_name ? f_class_get_name(k) : "?";
            if (!kn) kn = "?";
            void *it = NULL, *m;
            while ((m = f_class_get_methods(k, &it))) {
                const char *mn = mi_name(m);
                if (!mn || !kw(mn)) continue;
                nxs_log("RES %s ::%s(%s) -> %p", iname, kn, mn, m);
                g_total++;
                uintptr_t *w = (uintptr_t *)m;
                for (int o = 0; o < 8; o++) {
                    uintptr_t v = w[o];
                    if (v >= g_ufbase && v < g_ufbase + UFSPAN) g_inr[o]++;
                    int found = 0;
                    for (int j = 0; j < g_nd[o]; j++)
                        if (g_off[o][j] == v) { found = 1; break; }
                    if (!found && g_nd[o] < 128) g_off[o][g_nd[o]++] = v;
                }
                if (!strcmp(kn, "UIHudNameEnemyController") && !strcmp(mn, "IsHeadShotCollider")) g_mi_hs = m;
                if (!strcmp(kn, "UGCAnimationControllerComplex") && !strcmp(mn, "findBodyPartIndexExact")) g_mi_find = m;
                if (!strcmp(kn, "Player") && !strcmp(mn, "get_NeckBone")) g_mi_neck = m;
                if (!strcmp(kn, "Player") && !strcmp(mn, "IsInNoHeadShotState")) g_mi_nohs = m;
            }
        }
    }
    nxs_log("res fim %d linhas", g_total);
    for (int o = 0; o < 8; o++) {
        nxs_log("OFF %d nd=%d inr=%d w0=%p w1=%p w2=%p", o, g_nd[o], g_inr[o],
                (void *)g_off[o][0], (void *)g_off[o][1], (void *)g_off[o][2]);
    }
    if (g_total > 0 && g_inr[0] >= (g_total * 9) / 10) {
        g_best = 0;
    } else {
        int best = -1;
        for (int o = 0; o < 8; o++)
            if (g_total > 0 && g_inr[o] == g_total && g_nd[o] == g_total) { best = o; break; }
        if (best < 0)
            for (int o = 0; o < 8; o++)
                if (g_inr[o] > 0 && (best < 0 || g_inr[o] > g_inr[best])) best = o;
        g_best = best;
    }
    nxs_log("BEST off=%d total=%d", g_best, g_total);
    nxs_log("KEY hs=%p find=%p neck=%p nohs=%p", g_mi_hs, g_mi_find, g_mi_neck, g_mi_nohs);
    if (g_mi_hs) nxs_log("KEYADDR hs=%p", (void *)((uintptr_t *)g_mi_hs)[0]);
    ui_status("fim %d off %d", g_total, g_best);
}

static int patch_bytes(void *a, const uint32_t *ins, int n) {
    uintptr_t p = (uintptr_t)a & ~0xFFFULL;
    uintptr_t end = ((uintptr_t)a + (uintptr_t)n * 4 + 0xFFFULL) & ~0xFFFULL;
    kern_return_t kr = vm_protect(mach_task_self(), (vm_address_t)p,
                                  (vm_size_t)(end - p), false,
                                  VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr) { nxs_log("vmprot kr=%d", kr); return 0; }
    memcpy(a, ins, (size_t)n * 4);
    sys_icache_invalidate(a, (size_t)n * 4);
    return 1;
}

static void do_patch(void) {
    if (g_best < 0) { nxs_log("patch sem offset"); ui_status("sem offset"); return; }
    if (!g_mi_hs) { nxs_log("patch sem alvo"); ui_status("sem alvo"); return; }
    void *a = (void *)(((uintptr_t *)g_mi_hs)[g_best]);
    nxs_log("patch off=%d addr=%p", g_best, a);
    if (!a || (uintptr_t)a < g_ufbase || (uintptr_t)a >= g_ufbase + UFSPAN) {
        nxs_log("addr fora de faixa");
        ui_status("addr fora");
        return;
    }
    uint32_t *q = (uint32_t *)a;
    nxs_log("antes %08x %08x", q[0], q[1]);
    uint32_t ins[2] = {0x52800020u, 0xD65F03C0u}; // mov w0,#1 ; ret
    int r = patch_bytes(a, ins, 2);
    nxs_log("res %d depois %08x %08x", r, q[0], q[1]);
    ui_status("patch %s", r ? "ok" : "falhou");
}

// ---------------- UI ----------------

@interface NXS : NSObject
+ (instancetype)shared;
- (void)build;
- (void)expand;
- (void)collapse;
- (void)tabTap:(id)s;
- (void)toggle:(id)s;
- (void)scanTap:(id)s;
- (void)patchTap:(id)s;
- (void)hideTap:(id)s;
@end

static UIWindow *g_win;
static UIButton *g_tab;
static UIButton *g_btnOn;
static CGFloat g_x = 10, g_y = 58;

@implementation NXS
+ (instancetype)shared {
    static NXS *s; static dispatch_once_t t;
    dispatch_once(&t, ^{ s = [NXS new]; });
    return s;
}

- (void)build {
    UIWindowScene *sc = nil;
    for (UIScene *s in UIApplication.sharedApplication.connectedScenes)
        if ([s isKindOfClass:UIWindowScene.class]) { sc = (UIWindowScene *)s; break; }
    if (!sc) { nxs_log("ui sem scene"); return; }

    g_win = [[UIWindow alloc] initWithWindowScene:sc];
    g_win.windowLevel = UIWindowLevelNormal + 1;
    g_win.frame = CGRectMake(g_x, g_y, TAB_W, TAB_H);
    g_win.backgroundColor = UIColor.clearColor;
    UIViewController *vc = [UIViewController new];
    vc.view.backgroundColor = UIColor.clearColor;
    g_win.rootViewController = vc;
    g_win.hidden = NO;

    g_tab = [UIButton buttonWithType:UIButtonTypeSystem];
    g_tab.frame = CGRectMake(0, 0, TAB_W, TAB_H);
    g_tab.backgroundColor = [UIColor colorWithWhite:0 alpha:0.6];
    g_tab.layer.cornerRadius = 7;
    [g_tab setTitle:@"NXS" forState:UIControlStateNormal];
    [g_tab setTitleColor:UIColor.greenColor forState:UIControlStateNormal];
    g_tab.titleLabel.font = [UIFont boldSystemFontOfSize:12];
    [g_tab addTarget:self action:@selector(tabTap:) forControlEvents:UIControlEventTouchUpInside];
    [vc.view addSubview:g_tab];

    g_panel = [[UIView alloc] initWithFrame:CGRectMake(0, 0, PAN_W, PAN_H)];
    g_panel.backgroundColor = [UIColor colorWithWhite:0 alpha:0.86];
    g_panel.layer.cornerRadius = 10;
    g_panel.hidden = YES;

    UILabel *t = [[UILabel alloc] initWithFrame:CGRectMake(8, 4, 160, 16)];
    t.text = @"NEXUS v" NXS_VER;
    t.textColor = UIColor.greenColor;
    t.font = [UIFont boldSystemFontOfSize:12];
    [g_panel addSubview:t];

    g_stat = [[UILabel alloc] initWithFrame:CGRectMake(8, 20, 160, 14)];
    g_stat.text = @"pronto";
    g_stat.textColor = UIColor.yellowColor;
    g_stat.font = [UIFont systemFontOfSize:9];
    [g_panel addSubview:g_stat];

    g_btnOn = [UIButton buttonWithType:UIButtonTypeSystem];
    g_btnOn.frame = CGRectMake(8, 38, 160, 32);
    [g_btnOn setTitle:@"BYPASS: ON" forState:UIControlStateNormal];
    g_btnOn.titleLabel.font = [UIFont systemFontOfSize:13];
    [g_btnOn addTarget:self action:@selector(toggle:) forControlEvents:UIControlEventTouchUpInside];
    [g_panel addSubview:g_btnOn];

    NSArray *names = @[@"RESOLVER", @"PATCH", @"HIDE"];
    SEL sels[3] = {@selector(scanTap:), @selector(patchTap:), @selector(hideTap:)};
    for (int i = 0; i < 3; i++) {
        UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
        b.frame = CGRectMake(8, 74 + i * 36, 160, 32);
        [b setTitle:names[i] forState:UIControlStateNormal];
        b.titleLabel.font = [UIFont systemFontOfSize:13];
        [b addTarget:self action:sels[i] forControlEvents:UIControlEventTouchUpInside];
        [g_panel addSubview:b];
    }

    UILabel *k = [[UILabel alloc] initWithFrame:CGRectMake(8, 184, 160, 24)];
    k.text = @"aba NXS = abrir";
    k.textColor = UIColor.lightGrayColor;
    k.font = [UIFont systemFontOfSize:9];
    [g_panel addSubview:k];

    [vc.view addSubview:g_panel];

    UIWindow *host = nil;
    for (UIWindow *w in sc.windows) if (w != g_win) { host = w; break; }
    if (host) {
        [host makeKeyAndVisible];
        nxs_log("ui ok host=%p key", host);
    } else {
        nxs_log("ui ok sem host");
    }
}

- (void)expand {
    g_tab.hidden = YES;
    g_win.frame = CGRectMake(g_x, g_y, PAN_W, PAN_H);
    g_panel.hidden = NO;
    nxs_log("menu=open");
}

- (void)collapse {
    g_panel.hidden = YES;
    g_win.frame = CGRectMake(g_x, g_y, TAB_W, TAB_H);
    g_tab.hidden = NO;
    nxs_log("menu=closed");
}

- (void)tabTap:(id)s { [self expand]; }
- (void)toggle:(id)s {
    g_on = !g_on;
    [g_btnOn setTitle:(g_on ? @"BYPASS: ON" : @"BYPASS: OFF") forState:UIControlStateNormal];
    nxs_log("bypass=%d", g_on);
}
- (void)scanTap:(id)s { nxs_log("tap res"); do_scan(); }
- (void)patchTap:(id)s { nxs_log("tap patch"); do_patch(); }
- (void)hideTap:(id)s { [self collapse]; }
@end

__attribute__((constructor))
static void nxs_entry(void) {
    NSString *bp = [[NSBundle mainBundle] bundlePath];
    snprintf(g_scd, sizeof g_scd, "%s/nxs_scd", [bp UTF8String]);
    char doc[512];
    snprintf(doc, sizeof doc, "%s/Documents/scd", [NSHomeDirectory() UTF8String]);
    nxs_log("=== NEXUS v" NXS_VER " ===");
    nxs_log("scd=%s n=%d", g_scd, cnt(g_scd));
    nxs_log("docscd=%s n=%d", doc, cnt(doc));
    log_prov();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC),
                   dispatch_get_main_queue(), ^{
        [[NXS shared] build];
        nxs_log("dlsym probe %p", dlsym(RTLD_DEFAULT, "il2cpp_domain_get"));
    });
}
