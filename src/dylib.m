#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <dlfcn.h>

typedef struct Il2CppDomain Il2CppDomain;

static NSString *gLogPath = nil;
static UILabel *gLabel = nil;
static UIWindow *gWin = nil;
static int gTries = 0;

static void say(NSString *s) {
    NSDateFormatter *f = [NSDateFormatter new];
    f.dateFormat = @"HH:mm:ss";
    NSString *line = [NSString stringWithFormat:@"%@ %@\n", [f stringFromDate:NSDate.date], s];
    if (gLogPath) {
        FILE *fp = fopen(gLogPath.UTF8String, "a");
        if (fp) { fputs(line.UTF8String, fp); fclose(fp); }
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gLabel) gLabel.text = [gLabel.text stringByAppendingFormat:@"\n%@", s];
    });
}

static void showOverlay(void);

static void buildWindow(UIWindowScene *sc) {
    CGRect b = sc.screen.bounds;
    gWin = [[UIWindow alloc] initWithFrame:CGRectMake(0, 40, b.size.width, 200)];
    gWin.windowScene = sc;
    gWin.windowLevel = UIWindowLevelAlert + 1;
    UIViewController *vc = [UIViewController new];
    vc.view.backgroundColor = [UIColor colorWithWhite:0 alpha:0.5];
    UILabel *l = [[UILabel alloc] initWithFrame:CGRectInset(vc.view.bounds, 6, 6)];
    l.numberOfLines = 0;
    l.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightRegular];
    l.textColor = UIColor.greenColor;
    l.text = @"NEXUS v0.2";
    gLabel = l;
    [vc.view addSubview:l];
    gWin.rootViewController = vc;
    [gWin makeKeyAndVisible];
}

static void showOverlay(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gWin) return;
        UIWindowScene *sc = nil;
        for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
            if ([s isKindOfClass:[UIWindowScene class]]) { sc = (UIWindowScene *)s; break; }
        }
        if (!sc) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{ showOverlay(); });
            return;
        }
        buildWindow(sc);
    });
}

static BOOL tryOnce(void) {
    NSString *p = [[[NSBundle mainBundle] bundlePath]
        stringByAppendingPathComponent:@"Frameworks/UnityFramework.framework/UnityFramework"];
    void *h = dlopen(p.UTF8String, RTLD_NOW);
    if (!h) {
        say([NSString stringWithFormat:@"dlopen falhou: %s", dlerror()]);
        return NO;
    }
    void *sym = dlsym(h, "il2cpp_domain_get");
    if (!sym) {
        say(@"sem il2cpp_domain_get");
        return NO;
    }
    typedef Il2CppDomain *(*FnDomain)(void);
    Il2CppDomain *dom = ((FnDomain)sym)();
    say([NSString stringWithFormat:@"il2cpp ok dom=%p", dom]);
    void *sym2 = dlsym(h, "il2cpp_domain_get_assemblies");
    if (sym2) {
        typedef size_t (*FnAsm)(const Il2CppDomain *, size_t *);
        size_t n = 0;
        ((FnAsm)sym2)(dom, &n);
        say([NSString stringWithFormat:@"assemblies=%zu", n]);
    } else {
        say(@"sem il2cpp_domain_get_assemblies");
    }
    return YES;
}

static void retry(void) {
    if (gTries++ > 60) {
        say(@"desisti");
        return;
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        if (!tryOnce()) retry();
    });
}

__attribute__((constructor)) static void entry(void) {
    gLogPath = [[NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject]
        stringByAppendingPathComponent:@"nexus.log"];
    say(@"constructor executou");
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        showOverlay();
        retry();
    });
}
