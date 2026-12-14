#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <dlfcn.h>

#define NXS_VER "1.9"

typedef struct Il2CppDomain Il2CppDomain;

typedef struct { const void *rep; const void *orig; } nxs_ipo;

extern CFTypeRef SecTaskCopyValueForEntitlement(void *task, CFStringRef key, CFErrorRef **err);
extern CFStringRef SecTaskCopySigningIdentifier(void *task, CFErrorRef **err);

static NSString *gLogPath = nil;
static UIView *gHost = nil;
static UIView *gPanel = nil;
static UILabel *gStatus = nil;
static int gTries = 0;
static int gAssemblies = -1;
static BOOL gAttached = NO;

static void *(*o_STCVFE)(void *, CFStringRef, CFErrorRef **);
static CFStringRef (*o_STCSI)(void *, CFErrorRef **);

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
        if ([k isEqualToString:@"com.apple.developer.associated-domains"])
            return CFBridgingRetain(@[@"applinks:game.ff.garena.com"]);
    }
    if (!o_STCVFE) o_STCVFE = dlsym(RTLD_NEXT, "SecTaskCopyValueForEntitlement");
    if (o_STCVFE) return o_STCVFE(task, key, err);
    return NULL;
}

static CFStringRef repl_STCSI(void *task, CFErrorRef **err) {
    return (CFStringRef)CFBridgingRetain(@"com.dts.freefireth");
}

__attribute__((used, section("__DATA,__interpose")))
static const nxs_ipo g_ipo[] = {
    { (const void *)repl_STCVFE, (const void *)SecTaskCopyValueForEntitlement },
    { (const void *)repl_STCSI, (const void *)SecTaskCopySigningIdentifier },
};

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
    gStatus.text = [NSString stringWithFormat:@"il2cpp: %@  bypass: on",
                    (gAssemblies >= 0 ? @"ok" : @"-")];
    [gPanel addSubview:gStatus];

    UIView *line = [[UIView alloc] initWithFrame:CGRectMake(16, 66, w - 32, 1)];
    line.backgroundColor = [UIColor colorWithWhite:1 alpha:0.15];
    [gPanel addSubview:line];

    UILabel *ph = [[UILabel alloc] initWithFrame:CGRectMake(16, 80, w - 32, 40)];
    ph.text = @"Aba de funcoes: proxima etapa";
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
    } else {
        say(@"sem il2cpp_domain_get_assemblies");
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
        say([NSString stringWithFormat:@"NEXUS v%s carregando", NXS_VER]);
        say(@"interpose: entitlements");
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            attachToGame();
            retryProbe();
        });
    });
}
