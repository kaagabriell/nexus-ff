#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <dlfcn.h>
#import <Security/Security.h>
#import <string.h>
#import <errno.h>
#import <mach-o/dyld.h>
#import <mach/vm_map.h>
#import <libkern/OSCacheControl.h>
#import <sys/mman.h>

static NSString *gLogPath = nil;
static UIView *gHost = nil;
static UIView *gPanel = nil;
static UILabel *gStatus = nil;
static BOOL gHooked = NO;

static void *r_STCVFE = NULL;
static void *r_dyld_count = NULL;
static void *r_dyld_name = NULL;
static void *r_dyld_header = NULL;

static uint32_t (*o_dyld_count)(void);
static const char *(*o_dyld_name)(uint32_t);
static const void *(*o_dyld_header)(uint32_t);
static CFTypeRef (*o_STCVFE)(void *, CFStringRef, CFErrorRef **);

static int *gVis = NULL;
static int gVisCount = 0;

static void say(NSString *s) {
    NSDateFormatter *f = [NSDateFormatter new];
    f.dateFormat = @"HH:mm:ss";
    NSString *line = [NSString stringWithFormat:@"%@ %@\n", [f stringFromDate:NSDate.date], s];
    if (gLogPath) {
        FILE *fp = fopen(gLogPath.UTF8String, "a");
        if (fp) { fputs(line.UTF8String, fp); fclose(fp); }
    }
}

static void toggleMenu(void);

@interface Nxs : NSObject
@end

@implementation Nxs
+ (instancetype)shared { static Nxs *s = nil; if (!s) s = [Nxs new]; return s; }
- (void)onTap:(UITapGestureRecognizer *)g { toggleMenu(); }
- (void)onClose:(id)s { toggleMenu(); }
@end

static CFTypeRef repl_STCVFE(void *task, CFStringRef key, CFErrorRef **err) {
    if (key) {
        NSString *k = (__bridge NSString *)key;
        if ([k isEqualToString:@"application-identifier"])
            return CFBridgingRetain(@"98573T3W6L.com.dts.freefireth");
        if ([k isEqualToString:@"com.apple.developer.team-identifier"])
            return CFBridgingRetain(@"98573T3W6L");
        if ([k isEqualToString:@"get-task-allow"])
            return CFBridgingRetain(@NO);
        if ([k isEqualToString:@"com.apple.security.application-groups"])
            return CFBridgingRetain(@[@"group.freefire"]);
        if ([k isEqualToString:@"aps-environment"])
            return CFBridgingRetain(@"production");
    }
    return o_STCVFE ? o_STCVFE(task, key, err) : NULL;
}

static void computeVis(void) {
    if (gVis) return;
    if (!r_dyld_count || !r_dyld_name) return;
    uint32_t (*fc)(void) = (uint32_t (*)(void))r_dyld_count;
    const char *(*fn)(uint32_t) = (const char *(*)(uint32_t))r_dyld_name;
    int n = (int)fc();
    int *tmp = calloc(n + 1, sizeof(int));
    int c = 0;
    for (int i = 0; i < n; i++) {
        const char *nm = fn((uint32_t)i);
        if (!nm) continue;
        if (strstr(nm, "libnxs") || strstr(nm, "libsubstrate")) continue;
        tmp[c++] = i;
    }
    gVisCount = c;
    gVis = tmp;
}

static uint32_t repl_count(void) {
    computeVis();
    if (!gVis) return o_dyld_count ? o_dyld_count() : 0;
    return (uint32_t)gVisCount;
}

static const char *repl_name(uint32_t i) {
    computeVis();
    if (!gVis) return o_dyld_name ? o_dyld_name(i) : NULL;
    if (i >= (uint32_t)gVisCount) return o_dyld_name ? o_dyld_name(i) : NULL;
    return o_dyld_name ? o_dyld_name((uint32_t)gVis[i]) : NULL;
}

static const void *repl_header(uint32_t i) {
    computeVis();
    if (!gVis) return o_dyld_header ? o_dyld_header(i) : NULL;
    if (i >= (uint32_t)gVisCount) return o_dyld_header ? o_dyld_header(i) : NULL;
    return o_dyld_header ? o_dyld_header((uint32_t)gVis[i]) : NULL;
}

static void *makeTramp(void *target) {
    uint32_t *page = mmap(NULL, 0x4000, PROT_READ | PROT_WRITE | PROT_EXEC,
                          MAP_PRIVATE | MAP_ANON, -1, 0);
    if (page == MAP_FAILED) return NULL;
    memcpy(page, target, 16);
    page[4] = 0x58000050;
    page[5] = 0xD61F0200;
    *(void **)(page + 6) = (void *)((uintptr_t)target + 16);
    sys_icache_invalidate(page, 32);
    return page;
}

static BOOL patchJump(void *target, void *repl) {
    if (!target || !repl) return NO;
    uintptr_t page = (uintptr_t)target & ~(uintptr_t)0xFFF;
    kern_return_t kr = vm_protect(mach_task_self(), (vm_address_t)page, 0x4000, false,
                                  VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) {
        errno = 0;
        int mr = mprotect((void *)page, 0x4000, PROT_READ | PROT_WRITE | PROT_EXEC);
        say([NSString stringWithFormat:@"prot kr=%d mp=%d e=%d", kr, mr, errno]);
        if (mr != 0) return NO;
    }
    uint32_t *t = (uint32_t *)target;
    t[0] = 0x58000050;
    t[1] = 0xD61F0200;
    *(void **)(t + 2) = repl;
    sys_icache_invalidate(target, 16);
    return YES;
}

static void hookOne(const char *sym, void *repl, void **real, void **tramp) {
    void *p = dlsym(RTLD_DEFAULT, sym);
    if (!p) { say([NSString stringWithFormat:@"%s ausente", sym]); return; }
    void *tr = makeTramp(p);
    if (!tr) { say([NSString stringWithFormat:@"%s tramp falhou", sym]); return; }
    if (!patchJump(p, repl)) { say([NSString stringWithFormat:@"%s patch falhou", sym]); return; }
    *real = p;
    *tramp = tr;
    say([NSString stringWithFormat:@"%s ok", sym]);
}

static void installHooks(void) {
    if (gHooked) return;
    void *t = NULL;
    hookOne("SecTaskCopyValueForEntitlement", (void *)repl_STCVFE, &r_STCVFE, (void **)&o_STCVFE);
    hookOne("_dyld_image_count", (void *)repl_count, &r_dyld_count, &t); o_dyld_count = t; t = NULL;
    hookOne("_dyld_get_image_name", (void *)repl_name, &r_dyld_name, &t); o_dyld_name = t; t = NULL;
    hookOne("_dyld_get_image_header", (void *)repl_header, &r_dyld_header, &t); o_dyld_header = t;
    gHooked = (r_STCVFE != NULL);
    say([NSString stringWithFormat:@"hooks=%d", gHooked]);
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gStatus) gStatus.text = [NSString stringWithFormat:@"bypass: %@", (gHooked ? @"on" : @"off")];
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
    gPanel.layer.borderColor = [UIColor colorWithRed:0.25 green:0.85 blue:0.45 alpha:0.6].CGColor;
    gPanel.clipsToBounds = YES;

    UILabel *t = [[UILabel alloc] initWithFrame:CGRectMake(16, 10, w - 60, 28)];
    t.text = @"NEXUS";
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
    gStatus.text = [NSString stringWithFormat:@"bypass: %@", (gHooked ? @"on" : @"off")];
    [gPanel addSubview:gStatus];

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
        if (gHost) return;
        UIView *v = UIApplication.sharedApplication.keyWindow.rootViewController.view;
        if (!v) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.4 * NSEC_PER_SEC)),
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
    });
}

__attribute__((constructor)) static void entry(void) {
    gLogPath = [[NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject]
        stringByAppendingPathComponent:@"nexus.log"];
    say(@"constructor v1.4 prot");
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        installHooks();
        attachToGame();
    });
}
