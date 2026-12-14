#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <dlfcn.h>
#import <Security/Security.h>
#import <string.h>
#import <mach/vm_map.h>
#import <libkern/OSCacheControl.h>
#import <sys/mman.h>

static NSString *gLogPath = nil;
static UIView *gHost = nil;
static UIView *gPanel = nil;
static UILabel *gStatus = nil;
static BOOL gHooked = NO;

static void *r_STCVFE = NULL;
static CFTypeRef (*o_STCVFE)(void *, CFStringRef, CFErrorRef **);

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

static BOOL isPcRelative(uint32_t *p) {
    for (int i = 0; i < 4; i++) {
        uint32_t v = p[i];
        if ((v & 0x9F000000) == 0x90000000) return YES;
        if ((v & 0x9F000000) == 0x10000000) return YES;
        if ((v & 0xFC000000) == 0x14000000) return YES;
        if ((v & 0xFC000000) == 0x94000000) return YES;
        if ((v & 0xFF000000) == 0x18000000) return YES;
        if ((v & 0x7E000000) == 0x34000000) return YES;
    }
    return NO;
}

static void *makeTramp(void *target) {
    if (isPcRelative((uint32_t *)target)) return NULL;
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
    if (kr != KERN_SUCCESS) return NO;
    uint32_t *t = (uint32_t *)target;
    t[0] = 0x58000050;
    t[1] = 0xD61F0200;
    *(void **)(t + 2) = repl;
    sys_icache_invalidate(target, 16);
    return YES;
}

static void installHooks(void) {
    if (gHooked) return;
    void *p = dlsym(RTLD_DEFAULT, "SecTaskCopyValueForEntitlement");
    if (!p) { say(@"SecTask ausente"); return; }
    void *tr = makeTramp(p);
    if (!tr) { say(@"SecTask tramp inseguro"); return; }
    if (!patchJump(p, (void *)repl_STCVFE)) { say(@"SecTask patch falhou"); return; }
    r_STCVFE = p;
    o_STCVFE = (CFTypeRef (*)(void *, CFStringRef, CFErrorRef **))tr;
    gHooked = YES;
    say(@"bypass instalado");
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gStatus) gStatus.text = @"bypass: on";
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
    say(@"constructor v1.5");
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        installHooks();
        attachToGame();
    });
}
