#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <dlfcn.h>
#import <Security/Security.h>
#import <string.h>

static NSString *gLogPath = nil;
static UIView *gHost = nil;
static UIView *gPanel = nil;
static UILabel *gStatus = nil;
static BOOL gHooked = NO;

static void *(*o_STCVFE)(void *, CFStringRef, CFErrorRef **);
static CFStringRef (*o_STCSI)(void *, CFErrorRef **);
static uint32_t (*o_dyld_count)(void);
static const char *(*o_dyld_name)(uint32_t);
static const void *(*o_dyld_header)(uint32_t);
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

static CFStringRef repl_STCSI(void *task, CFErrorRef **err) {
    return (CFStringRef)CFBridgingRetain(@"com.dts.freefireth");
}

static void computeVis(void) {
    if (gVis) return;
    if (!o_dyld_count || !o_dyld_name) return;
    int n = (int)o_dyld_count();
    int *tmp = calloc(n + 1, sizeof(int));
    int c = 0;
    for (int i = 0; i < n; i++) {
        const char *nm = o_dyld_name((uint32_t)i);
        if (!nm) continue;
        if (strstr(nm, "libnxs") || strstr(nm, "libsubstrate")) continue;
        tmp[c++] = i;
    }
    gVisCount = c;
    gVis = tmp;
}

static uint32_t repl_count(void) {
    computeVis();
    return (uint32_t)gVisCount;
}

static const char *repl_name(uint32_t i) {
    computeVis();
    if (!gVis || i >= (uint32_t)gVisCount) return NULL;
    return o_dyld_name ? o_dyld_name((uint32_t)gVis[i]) : NULL;
}

static const void *repl_header(uint32_t i) {
    computeVis();
    if (!gVis || i >= (uint32_t)gVisCount) return NULL;
    return o_dyld_header ? o_dyld_header((uint32_t)gVis[i]) : NULL;
}

static void installHooks(void) {
    if (gHooked) return;
    void *ms = dlsym(RTLD_DEFAULT, "MSHookFunction");
    if (!ms) {
        void *s = dlopen("/usr/lib/libsubstrate.dylib", RTLD_NOW);
        if (!s) s = dlopen("@executable_path/Frameworks/libsubstrate.dylib", RTLD_NOW);
        if (s) ms = dlsym(s, "MSHookFunction");
    }
    if (!ms) { say(@"MSHookFunction ausente"); return; }
    typedef void (*FnHook)(void *, void *, void **);
    FnHook hook = (FnHook)ms;

    void *p1 = dlsym(RTLD_DEFAULT, "SecTaskCopyValueForEntitlement");
    if (p1) { hook(p1, (void *)repl_STCVFE, (void **)&o_STCVFE); say(@"hook entitlements ok"); }
    void *p2 = dlsym(RTLD_DEFAULT, "SecTaskCopySigningIdentifier");
    if (p2) { hook(p2, (void *)repl_STCSI, (void **)&o_STCSI); say(@"hook signing ok"); }
    void *p3 = dlsym(RTLD_DEFAULT, "_dyld_image_count");
    void *p4 = dlsym(RTLD_DEFAULT, "_dyld_get_image_name");
    void *p5 = dlsym(RTLD_DEFAULT, "_dyld_get_image_header");
    if (p3) { hook(p3, (void *)repl_count, (void **)&o_dyld_count); say(@"hook dyld count ok"); }
    if (p4) { hook(p4, (void *)repl_name, (void **)&o_dyld_name); say(@"hook dyld name ok"); }
    if (p5) { hook(p5, (void *)repl_header, (void **)&o_dyld_header); say(@"hook dyld header ok"); }

    gHooked = YES;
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
    say(@"constructor v0.6");
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        installHooks();
        attachToGame();
    });
}
