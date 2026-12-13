#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <dlfcn.h>

typedef struct Il2CppDomain Il2CppDomain;

static NSString *gLogPath = nil;
static UIView *gHost = nil;
static UIView *gPanel = nil;
static UILabel *gStatus = nil;
static int gTries = 0;
static int gAssemblies = -1;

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
+ (instancetype)shared {
    static Nxs *s = nil;
    if (!s) s = [Nxs new];
    return s;
}
- (void)onTap:(UITapGestureRecognizer *)g {
    toggleMenu();
}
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
    [x addTarget:Nxs.shared action:@selector(onTap:) forControlEvents:UIControlEventTouchUpInside];
    [gPanel addSubview:x];

    gStatus = [[UILabel alloc] initWithFrame:CGRectMake(16, 40, w - 32, 20)];
    gStatus.textColor = [UIColor colorWithWhite:0.7 alpha:1];
    gStatus.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    gStatus.text = [NSString stringWithFormat:@"il2cpp: %@  assemblies: %d",
                    (gAssemblies >= 0 ? @"ok" : @"aguardando"), gAssemblies];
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
        if (gHost) return;
        UIWindow *w = UIApplication.sharedApplication.keyWindow;
        UIView *v = w.rootViewController.view;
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
        say(@"gesto 3 dedos instalado");
        if (gAssemblies >= 0 && gStatus) {
            gStatus.text = [NSString stringWithFormat:@"il2cpp: ok  assemblies: %d", gAssemblies];
        }
    });
}

static void probeIl2cpp(void) {
    NSString *p = [[[NSBundle mainBundle] bundlePath]
        stringByAppendingPathComponent:@"Frameworks/UnityFramework.framework/UnityFramework"];
    void *h = dlopen(p.UTF8String, RTLD_NOW);
    if (!h) {
        say([NSString stringWithFormat:@"dlopen falhou: %s", dlerror()]);
        return;
    }
    void *sym = dlsym(h, "il2cpp_domain_get");
    void *sym2 = dlsym(h, "il2cpp_domain_get_assemblies");
    if (!sym || !sym2) {
        say(@"simbolos il2cpp ausentes");
        return;
    }
    typedef Il2CppDomain *(*FnDomain)(void);
    typedef size_t (*FnAsm)(const Il2CppDomain *, size_t *);
    Il2CppDomain *dom = ((FnDomain)sym)();
    size_t n = 0;
    ((FnAsm)sym2)(dom, &n);
    gAssemblies = (int)n;
    say([NSString stringWithFormat:@"il2cpp ok assemblies=%zu", n]);
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gStatus) gStatus.text = [NSString stringWithFormat:@"il2cpp: ok  assemblies: %d", gAssemblies];
    });
}

static void startProbe(void) {
    if (gTries++ > 60) { say(@"desisti"); return; }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        if (gAssemblies < 0) { probeIl2cpp(); startProbe(); }
    });
}

__attribute__((constructor)) static void entry(void) {
    gLogPath = [[NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject]
        stringByAppendingPathComponent:@"nexus.log"];
    say(@"constructor executou v0.3");
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        attachToGame();
        startProbe();
    });
}
