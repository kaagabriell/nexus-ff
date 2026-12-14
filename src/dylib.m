#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <dlfcn.h>
#import <Security/Security.h>
#import <string.h>
#import <mach-o/dyld.h>

extern CFTypeRef SecTaskCopyValueForEntitlement(void *task, CFStringRef entitlement, CFErrorRef *error);
extern CFStringRef SecTaskCopySigningIdentifier(void *task, CFErrorRef *error);

static NSString *gLogPath = nil;
static UIView *gHost = nil;
static UIView *gPanel = nil;
static UILabel *gStatus = nil;
static BOOL gHooked = NO;

static CFTypeRef (*o_STCVFE)(void *, CFStringRef, CFErrorRef **);
static CFStringRef (*o_STCSI)(void *, CFErrorRef **);
static uint32_t (*o_dyld_count)(void);
static const char *(*o_dyld_name)(uint32_t);
static const void *(*o_dyld_header)(uint32_t);

static int *gVis = NULL;
static int gVisCount = 0;
static volatile int gBusy = 0;
static volatile int gReady = 0;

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
    if (o_STCVFE) return o_STCVFE(task, key, (CFErrorRef *)err);
    return NULL;
}

static CFStringRef repl_STCSI(void *task, CFErrorRef **err) {
    if (o_STCSI) {
        CFStringRef r = o_STCSI(task, (CFErrorRef *)err);
        if (r) return r;
    }
    return (CFStringRef)CFBridgingRetain(@"com.dts.freefireth");
}

static void computeVis(void) {
    if (gReady) return;
    if (gBusy) return;
    gBusy = 1;
    int n = o_dyld_count ? (int)o_dyld_count() : 0;
    if (n > 0) {
        int *tmp = calloc(n + 1, sizeof(int));
        int c = 0;
        for (int i = 0; i < n; i++) {
            const char *nm = o_dyld_name ? o_dyld_name((uint32_t)i) : NULL;
            if (!nm) continue;
            if (strstr(nm, "libnxs") || strstr(nm, "libsubstrate") ||
                strstr(nm, "LoadControl") || strstr(nm, "CydiaSubstrate")) continue;
            tmp[c++] = i;
        }
        gVisCount = c;
        if (gVis) free(gVis);
        gVis = tmp;
        if (c > 0) gReady = 1;
        say([NSString stringWithFormat:@"vis total=%d visiveis=%d", n, c]);
    } else {
        say(@"vis total=0 (tentativa)");
    }
    gBusy = 0;
}

static uint32_t repl_count(void) {
    if (gBusy) return gReady ? (uint32_t)gVisCount : 0;
    computeVis();
    if (gReady) return (uint32_t)gVisCount;
    return 0;
}

static const char *repl_name(uint32_t i) {
    if (gBusy) return NULL;
    computeVis();
    if (!gReady) return NULL;
    if (i >= (uint32_t)gVisCount) return NULL;
    return o_dyld_name ? o_dyld_name((uint32_t)gVis[i]) : NULL;
}

static const void *repl_header(uint32_t i) {
    if (gBusy) return NULL;
    computeVis();
    if (!gReady) return NULL;
    if (i >= (uint32_t)gVisCount) return NULL;
    return o_dyld_header ? o_dyld_header((uint32_t)gVis[i]) : NULL;
}

typedef struct { const void *rep; const void *orig; } nxs_pair_t;

__attribute__((used, section("__DATA,__interpose")))
static const nxs_pair_t g_pairs[] = {
    { (const void *)repl_STCVFE, (const void *)SecTaskCopyValueForEntitlement },
    { (const void *)repl_STCSI, (const void *)SecTaskCopySigningIdentifier },
    { (const void *)repl_count, (const void *)_dyld_image_count },
    { (const void *)repl_name, (const void *)_dyld_get_image_name },
    { (const void *)repl_header, (const void *)_dyld_get_image_header },
};

static void *resolveIn(const char *path, const char *sym) {
    void *h = dlopen(path, RTLD_NOW);
    if (!h) return NULL;
    return dlsym(h, sym);
}

static void resolveOriginals(void) {
    o_STCVFE = (CFTypeRef (*)(void *, CFStringRef, CFErrorRef **))
        resolveIn("/System/Library/Frameworks/Security.framework/Security", "SecTaskCopyValueForEntitlement");
    o_STCSI = (CFStringRef (*)(void *, CFErrorRef **))
        resolveIn("/System/Library/Frameworks/Security.framework/Security", "SecTaskCopySigningIdentifier");
    if (!o_STCVFE) o_STCVFE = (CFTypeRef (*)(void *, CFStringRef, CFErrorRef **))dlsym(RTLD_NEXT, "SecTaskCopyValueForEntitlement");

    o_dyld_count = (uint32_t (*)(void))resolveIn("/usr/lib/system/libdyld.dylib", "_dyld_image_count");
    o_dyld_name = (const char *(*)(uint32_t))resolveIn("/usr/lib/system/libdyld.dylib", "_dyld_get_image_name");
    o_dyld_header = (const void *(*)(uint32_t))resolveIn("/usr/lib/system/libdyld.dylib", "_dyld_get_image_header");
    if (!o_dyld_count) o_dyld_count = (uint32_t (*)(void))dlsym(RTLD_NEXT, "_dyld_image_count");
    if (!o_dyld_name) o_dyld_name = (const char *(*)(uint32_t))dlsym(RTLD_NEXT, "_dyld_get_image_name");
    if (!o_dyld_header) o_dyld_header = (const void *(*)(uint32_t))dlsym(RTLD_NEXT, "_dyld_get_image_header");

    gHooked = (o_STCVFE != NULL && o_STCVFE != (void *)repl_STCVFE);
    say([NSString stringWithFormat:@"orig ent=%p cnt=%p nm=%p hd=%p recursao=%@",
         o_STCVFE, o_dyld_count, o_dyld_name, o_dyld_header,
         (o_dyld_count == (void *)repl_count ? @"SIM" : @"nao")]);
    computeVis();
    if (gStatus) gStatus.text = [NSString stringWithFormat:@"bypass: %@", (gHooked ? @"on" : @"off")];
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
    say(@"constructor v1.7 handles");
    resolveOriginals();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ attachToGame(); });
}
