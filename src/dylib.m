#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <dlfcn.h>
#import <Security/Security.h>
#import <string.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>
#import <mach/vm_map.h>

static NSString *gLogPath = nil;
static UIView *gHost = nil;
static UIView *gPanel = nil;
static UILabel *gStatus = nil;
static BOOL gHooked = NO;

static CFTypeRef (*r_STCVFE)(void *, CFStringRef, CFErrorRef **);
static uint32_t (*r_dyld_count)(void);
static const char *(*r_dyld_name)(uint32_t);
static const void *(*r_dyld_header)(uint32_t);

static CFTypeRef (*o_STCVFE)(void *, CFStringRef, CFErrorRef **);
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
    if (o_STCVFE) return o_STCVFE(task, key, err);
    if (r_STCVFE) return r_STCVFE(task, key, err);
    return NULL;
}

static int rebindImage(void *hdr, const char **names, void **repls, void **origs, int n) {
    struct mach_header_64 *h = (struct mach_header_64 *)hdr;
    if (!h || h->magic != MH_MAGIC_64) return 0;
    struct symtab_command *st = NULL;
    struct dysymtab_command *dys = NULL;
    struct segment_command_64 *linkedit = NULL;
    uintptr_t cur = (uintptr_t)h + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < h->ncmds; i++) {
        struct load_command *lc = (struct load_command *)cur;
        if (lc->cmd == LC_SYMTAB) st = (struct symtab_command *)lc;
        else if (lc->cmd == LC_DYSYMTAB) dys = (struct dysymtab_command *)lc;
        else if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64 *sc = (struct segment_command_64 *)lc;
            if (strcmp(sc->segname, "__LINKEDIT") == 0) linkedit = sc;
        }
        cur += lc->cmdsize;
    }
    if (!st || !dys || !linkedit) return 0;
    if (dys->nindirectsyms == 0) return 0;
    intptr_t base = (intptr_t)h;
    struct nlist_64 *syms = (struct nlist_64 *)(base + st->symoff);
    char *strs = (char *)(base + st->stroff);
    uint32_t *ind = (uint32_t *)(base + dys->indirectsymoff);

    cur = (uintptr_t)h + sizeof(struct mach_header_64);
    int done = 0;
    for (uint32_t i = 0; i < h->ncmds; i++) {
        struct load_command *lc = (struct load_command *)cur;
        if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64 *sc = (struct segment_command_64 *)lc;
            struct section_64 *s = (struct section_64 *)((uintptr_t)sc + sizeof(struct segment_command_64));
            for (uint32_t k = 0; k < sc->nsects; k++, s++) {
                if (strcmp(s->sectname, "__la_symbol_ptr") != 0 &&
                    strcmp(s->sectname, "__nl_symbol_ptr") != 0 &&
                    strcmp(s->sectname, "__got") != 0) continue;
                uintptr_t start = base + s->offset;
                size_t cnt = s->size / sizeof(void *);
                for (size_t p = 0; p < cnt; p++) {
                    uint32_t idx = ind[s->reserved1 + p];
                    if ((idx & 0x80000000) || idx == 0x40000000 || idx == 0) continue;
                    const char *nm = strs + syms[idx].n_un.n_strx;
                    for (int j = 0; j < n; j++) {
                        if (!names[j] || strcmp(nm, names[j]) != 0) continue;
                        void **slot = (void **)(start + p * sizeof(void *));
                        if (*slot == repls[j]) continue;
                        vm_protect(mach_task_self(), (vm_address_t)((uintptr_t)slot & ~0xFFF),
                                   0x2000, false, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
                        if (origs[j] == NULL) origs[j] = *slot;
                        *slot = repls[j];
                        done++;
                    }
                }
            }
        }
        cur += lc->cmdsize;
    }
    return done;
}

static void computeVis(void) {
    if (gVis) return;
    if (!r_dyld_count || !r_dyld_name) return;
    int n = (int)r_dyld_count();
    int *tmp = calloc(n + 1, sizeof(int));
    int c = 0;
    for (int i = 0; i < n; i++) {
        const char *nm = r_dyld_name((uint32_t)i);
        if (!nm) continue;
        if (strstr(nm, "libnxs") || strstr(nm, "libsubstrate")) continue;
        tmp[c++] = i;
    }
    gVisCount = c;
    gVis = tmp;
}

static uint32_t repl_count(void) {
    computeVis();
    if (!gVis) return r_dyld_count ? r_dyld_count() : 0;
    return (uint32_t)gVisCount;
}

static const char *repl_name(uint32_t i) {
    computeVis();
    if (!gVis) return r_dyld_name ? r_dyld_name(i) : NULL;
    if (i >= (uint32_t)gVisCount) return NULL;
    return r_dyld_name ? r_dyld_name((uint32_t)gVis[i]) : NULL;
}

static const void *repl_header(uint32_t i) {
    computeVis();
    if (!gVis) return r_dyld_header ? r_dyld_header(i) : NULL;
    if (i >= (uint32_t)gVisCount) return NULL;
    return r_dyld_header ? r_dyld_header((uint32_t)gVis[i]) : NULL;
}

static void installHooks(void) {
    if (gHooked) return;
    r_dyld_count = dlsym(RTLD_DEFAULT, "_dyld_image_count");
    r_dyld_name = dlsym(RTLD_DEFAULT, "_dyld_get_image_name");
    r_dyld_header = dlsym(RTLD_DEFAULT, "_dyld_get_image_header");
    r_STCVFE = dlsym(RTLD_DEFAULT, "SecTaskCopyValueForEntitlement");

    const char *names[5] = {"_dyld_image_count", "_dyld_get_image_name", "_dyld_get_image_header",
                            "SecTaskCopyValueForEntitlement", "SecTaskCopySigningIdentifier"};
    void *repls[5] = {(void *)repl_count, (void *)repl_name, (void *)repl_header,
                      (void *)repl_STCVFE, (void *)repl_STCVFE};
    void *origs[5] = {NULL, NULL, NULL, NULL, NULL};

    NSString *bp = [[NSBundle mainBundle] bundlePath];
    uint32_t total = _dyld_image_count();
    int sum = 0;
    for (uint32_t i = 0; i < total; i++) {
        const char *path = _dyld_get_image_name(i);
        if (!path) continue;
        NSString *p = [NSString stringWithUTF8String:path];
        if (![p hasPrefix:bp]) continue;
        int r = rebindImage((void *)_dyld_get_image_header(i), names, repls, origs, 5);
        if (r) {
            sum += r;
            say([NSString stringWithFormat:@"img %@ -> %d", [p lastPathComponent], r]);
        }
    }
    o_dyld_count = origs[0];
    o_dyld_name = origs[1];
    o_dyld_header = origs[2];
    o_STCVFE = origs[3];
    say([NSString stringWithFormat:@"rebind total=%d ent=%p cnt=%p", sum, o_STCVFE, o_dyld_count]);

    gHooked = (sum > 0);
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
    say(@"constructor v1.1 multi-image");
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        installHooks();
        attachToGame();
    });
}
