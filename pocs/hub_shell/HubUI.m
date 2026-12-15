// HubUI.m — programmatic UIKit UI for the W0lfSword Hub test harness.
// No Swift, no storyboards: arm64 / iOS 15+ tab bar with scrollable stacks.
//
// Tabs:
//   Device  — L8.1 device/test matrix, L6.2 kernel info, L5.5 escalation summary
//   Exploit — L6.1 run/stop controls + confirmation alert + live status
//   Probes  — L4 safe-mode toggle/export, L5.3 SSV panel, L5.4 per-test rows
//   Logs    — L6.3 scrollable severity-colored TweakLog stream + export
//   Crashes — L6.4 .ips crash/panic scan rows + JSON bundle export

#import "HubUI.h"
#import "HubController.h"
#import "hub_guard.h"
#import "hub_log.h"
#import "engine_stubs.h"
#import "kexploit/kexploit_opa334.h"
#import <string.h>
#import <errno.h>

#if __has_feature(objc_arc)
#define HUB_RET(...) (__VA_ARGS__)
#else
#define HUB_RET(...) [(__VA_ARGS__) autorelease]
#endif

static UIColor *HubBgColor(void) {
    return [UIColor colorWithRed:0.035 green:0.045 blue:0.065 alpha:1.0];
}
static UIColor *HubPanelColor(void) {
    return [UIColor colorWithRed:0.075 green:0.09 blue:0.12 alpha:1.0];
}
static UIColor *HubTextColor(void) {
    return [UIColor colorWithRed:0.86 green:0.92 blue:1.0 alpha:1.0];
}
static UIColor *HubAccentColor(void) {
    return [UIColor colorWithRed:0.55 green:0.82 blue:1.0 alpha:1.0];
}
static UIColor *HubDimColor(void) {
    return [UIColor colorWithRed:0.58 green:0.66 blue:0.76 alpha:1.0];
}

static UIFont *HubMonoFont(CGFloat size) {
    return [UIFont monospacedSystemFontOfSize:size weight:UIFontWeightRegular];
}
static UIFont *HubMonoBold(CGFloat size) {
    return [UIFont monospacedSystemFontOfSize:size weight:UIFontWeightSemibold];
}

static UILabel *HubMakeLabel(NSString *text, UIFont *font, UIColor *color) {
    UILabel *l = [[UILabel alloc] init];
    l.text = text;
    l.font = font;
    l.textColor = color;
    l.numberOfLines = 0;
    l.lineBreakMode = NSLineBreakByWordWrapping;
    l.translatesAutoresizingMaskIntoConstraints = NO;
    return HUB_RET(l);
}

static UIButton *HubMakeButton(NSString *title, UIColor *bg, UIColor *fg) {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    [b setTitle:title forState:UIControlStateNormal];
    [b setTitleColor:fg forState:UIControlStateNormal];
    [b setTitleColor:[fg colorWithAlphaComponent:0.4] forState:UIControlStateDisabled];
    b.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold];
    b.backgroundColor = bg;
    b.layer.cornerRadius = 8.0;
    b.translatesAutoresizingMaskIntoConstraints = NO;
    [b.heightAnchor constraintEqualToConstant:40.0].active = YES;
    return b;
}

static UIStackView *HubMakeRow(NSArray *views) {
    UIStackView *row = [[UIStackView alloc] initWithArrangedSubviews:views];
    row.axis = UILayoutConstraintAxisHorizontal;
    row.spacing = 8.0;
    row.alignment = UIStackViewAlignmentFill;
    row.distribution = UIStackViewDistributionFillEqually;
    row.translatesAutoresizingMaskIntoConstraints = NO;
    return HUB_RET(row);
}

static void HubClearStack(UIStackView *stack) {
    NSArray *views = [stack.arrangedSubviews copy];
    for (UIView *v in views) {
        [stack removeArrangedSubview:v];
        [v removeFromSuperview];
    }
}

static UIColor *HubStatusColor(NSString *status) {
    if ([status isEqualToString:@"PASS"]) return [UIColor systemGreenColor];
    if ([status isEqualToString:@"DENIED"]) return [UIColor systemOrangeColor];
    if ([status isEqualToString:@"FAIL"] || [status isEqualToString:@"TIMEOUT"]) return [UIColor systemRedColor];
    if ([status isEqualToString:@"SKIPPED"]) return HubDimColor();
    return HubTextColor();
}

static UIColor *HubKindColor(NSString *kind) {
    if ([kind isEqualToString:@"KERNEL"]) return [UIColor systemRedColor];
    if ([kind isEqualToString:@"SEP"]) return [UIColor systemOrangeColor];
    if ([kind isEqualToString:@"MTE"]) return [UIColor systemPurpleColor];
    if ([kind isEqualToString:@"USERSPACE"]) return [UIColor systemYellowColor];
    return HubDimColor();
}

static UIColor *HubSeverityColor(NSString *line) {
    NSString *l = [line lowercaseString];
    if ([l containsString:@"[fatal]"] || [l containsString:@"error"] ||
        [l containsString:@"failed"] || [l containsString:@"panic"] ||
        [l containsString:@"exception"] || [l containsString:@"denied"] ||
        [l containsString:@"refused"]) {
        return [UIColor colorWithRed:1.0 green:0.36 blue:0.36 alpha:1.0];
    }
    if ([l containsString:@"warn"] || [l containsString:@"retry"] ||
        [l containsString:@"skipped"] || [l containsString:@"unavailable"] ||
        [l containsString:@"blocked"] || [l containsString:@"stopping"] ||
        [l containsString:@"stopped"]) {
        return [UIColor colorWithRed:1.0 green:0.68 blue:0.25 alpha:1.0];
    }
    if ([l containsString:@" ok"] || [l containsString:@"success"] ||
        [l containsString:@"pass"] || [l containsString:@"escaped"] ||
        [l containsString:@"active"] || [l containsString:@"confirmed"] ||
        [l containsString:@"live"] || [l containsString:@"resolved"]) {
        return [UIColor colorWithRed:0.42 green:0.92 blue:0.52 alpha:1.0];
    }
    return [UIColor colorWithRed:0.68 green:0.86 blue:1.0 alpha:1.0];
}

// ---------------------------------------------------------------------------
// base scrollable stack controller
// ---------------------------------------------------------------------------

@interface HubBaseViewController : UIViewController
@property (nonatomic, retain) UIScrollView *scrollView;
@property (nonatomic, retain) UIStackView *contentStack;
- (void)setupScroll;
- (UIStackView *)addSectionTitle:(NSString *)title;
- (void)buildUI;
- (void)refreshUI;
- (void)showAlertTitle:(NSString *)title message:(NSString *)message;
@end

@implementation HubBaseViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = HubBgColor();
    [self setupScroll];
    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(onNotification:)
                                                 name:HubControllerDidChangeNotification
                                               object:nil];
    [self buildUI];
    [self refreshUI];
}

- (void)setupScroll {
    self.scrollView = HUB_RET([[UIScrollView alloc] init]);
    self.scrollView.translatesAutoresizingMaskIntoConstraints = NO;
    self.scrollView.alwaysBounceVertical = YES;
    self.scrollView.keyboardDismissMode = UIScrollViewKeyboardDismissModeOnDrag;
    self.scrollView.backgroundColor = HubBgColor();
    [self.view addSubview:self.scrollView];

    self.contentStack = HUB_RET([[UIStackView alloc] init]);
    self.contentStack.axis = UILayoutConstraintAxisVertical;
    self.contentStack.spacing = 10.0;
    self.contentStack.alignment = UIStackViewAlignmentFill;
    self.contentStack.translatesAutoresizingMaskIntoConstraints = NO;
    [self.scrollView addSubview:self.contentStack];

    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [self.scrollView.topAnchor constraintEqualToAnchor:safe.topAnchor],
        [self.scrollView.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [self.scrollView.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [self.scrollView.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],

        [self.contentStack.topAnchor constraintEqualToAnchor:self.scrollView.contentLayoutGuide.topAnchor constant:14.0],
        [self.contentStack.leadingAnchor constraintEqualToAnchor:self.scrollView.frameLayoutGuide.leadingAnchor constant:14.0],
        [self.contentStack.trailingAnchor constraintEqualToAnchor:self.scrollView.frameLayoutGuide.trailingAnchor constant:-14.0],
        [self.contentStack.bottomAnchor constraintEqualToAnchor:self.scrollView.contentLayoutGuide.bottomAnchor constant:-24.0],
    ]];
}

- (UIStackView *)addSectionTitle:(NSString *)title {
    UILabel *header = HubMakeLabel(title, [UIFont systemFontOfSize:16 weight:UIFontWeightBold], HubAccentColor());
    [self.contentStack addArrangedSubview:header];
    UIStackView *body = HUB_RET([[UIStackView alloc] init]);
    body.axis = UILayoutConstraintAxisVertical;
    body.spacing = 8.0;
    body.alignment = UIStackViewAlignmentFill;
    body.translatesAutoresizingMaskIntoConstraints = NO;
    [self.contentStack addArrangedSubview:body];
    return body;
}

- (void)onNotification:(NSNotification *)note {
    (void)note;
    [self refreshUI];
}

- (void)buildUI {}
- (void)refreshUI {}

- (void)showAlertTitle:(NSString *)title message:(NSString *)message {
    UIAlertController *a = [UIAlertController alertControllerWithTitle:title
                                                               message:message
                                                        preferredStyle:UIAlertControllerStyleAlert];
    [a addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:a animated:YES completion:nil];
}

@end

// ---------------------------------------------------------------------------
// Device tab: L8.1 matrix + L6.2 kernel info + L5.5 escalation summary
// ---------------------------------------------------------------------------

@interface HubDeviceViewController : HubBaseViewController
@property (nonatomic, retain) UILabel *compatLabel;
@property (nonatomic, retain) UILabel *summaryLabel;
@property (nonatomic, retain) UILabel *kernelLabel;
@property (nonatomic, retain) UILabel *deviceLabel;
@property (nonatomic, retain) UILabel *matrixLabel;
@property (nonatomic, retain) UILabel *pathsLabel;
@property (nonatomic, retain) NSTimer *timer;
@end

@implementation HubDeviceViewController

- (void)viewDidLoad {
    self.title = @"Device";
    self.tabBarItem = [[UITabBarItem alloc] initWithTitle:@"Device"
                                                     image:[UIImage systemImageNamed:@"cpu"]
                                                       tag:0];
    [super viewDidLoad];
    self.timer = [NSTimer scheduledTimerWithTimeInterval:1.5
                                                  target:self
                                                selector:@selector(tick:)
                                                userInfo:nil
                                                 repeats:YES];
}

- (void)tick:(NSTimer *)t {
    (void)t;
    [self refreshUI];
}

- (void)buildUI {
    UIStackView *compat = [self addSectionTitle:@"Compatibility verdict (L8.1)"];
    self.compatLabel = HubMakeLabel(@"", HubMonoBold(13.0), HubTextColor());
    [compat addArrangedSubview:self.compatLabel];

    UIStackView *summary = [self addSectionTitle:@"Escalation report (L5.5)"];
    self.summaryLabel = HubMakeLabel(@"", HubMonoBold(13.0), HubTextColor());
    [summary addArrangedSubview:self.summaryLabel];
    UIButton *viewLog = HubMakeButton(@"View raw log", HubAccentColor(), [UIColor blackColor]);
    [viewLog addTarget:self action:@selector(onViewRawLog:) forControlEvents:UIControlEventTouchUpInside];
    UIButton *exportReport = HubMakeButton(@"Export hub-report.json", HubPanelColor(), HubTextColor());
    [exportReport addTarget:self action:@selector(onExportReport:) forControlEvents:UIControlEventTouchUpInside];
    [summary addArrangedSubview:HubMakeRow(@[viewLog, exportReport])];

    UIStackView *kernel = [self addSectionTitle:@"Kernel info (L6.2)"];
    self.kernelLabel = HubMakeLabel(@"", HubMonoFont(12.0), HubTextColor());
    [kernel addArrangedSubview:self.kernelLabel];

    UIStackView *device = [self addSectionTitle:@"Device info (L8.1)"];
    self.deviceLabel = HubMakeLabel(@"", HubMonoFont(11.5), HubTextColor());
    [device addArrangedSubview:self.deviceLabel];

    UIStackView *matrix = [self addSectionTitle:@"Test matrix (L8.1)"];
    self.matrixLabel = HubMakeLabel(@"", HubMonoFont(11.5), HubDimColor());
    [matrix addArrangedSubview:self.matrixLabel];

    UIStackView *paths = [self addSectionTitle:@"Log / report paths"];
    self.pathsLabel = HubMakeLabel(@"", HubMonoFont(11.0), HubDimColor());
    [paths addArrangedSubview:self.pathsLabel];
    UIButton *refresh = HubMakeButton(@"Refresh device info", HubPanelColor(), HubTextColor());
    [refresh addTarget:self action:@selector(onRefresh:) forControlEvents:UIControlEventTouchUpInside];
    [paths addArrangedSubview:refresh];
}

- (void)refreshUI {
    HubController *c = [HubController shared];
    self.compatLabel.text = c.compatibilityText ?: @"";
    self.compatLabel.textColor = [c.compatibility[@"kernel_path_supported"] boolValue]
        ? [UIColor systemGreenColor] : [UIColor systemOrangeColor];
    self.summaryLabel.text = c.escalationSummaryText ?: @"";
    self.kernelLabel.text = c.kernelInfoText ?: @"";
    self.deviceLabel.text = c.deviceInfoText ?: @"";
    self.matrixLabel.text = c.testMatrixText ?: @"";
    self.pathsLabel.text = [NSString stringWithFormat:@"Documents log: %@\nApp Support log: %@\nReport: %@\nCrash report: %@",
                            c.documentsLogPath ?: @"(nil)",
                            c.appSupportLogPath ?: @"(nil)",
                            c.reportPath ?: @"(nil)",
                            c.crashReportPath ?: @"(nil)"];
}

- (void)onViewRawLog:(UIButton *)sender {
    (void)sender;
    HubLogStep("UI", "View raw log tapped");
    for (UIViewController *vc in self.tabBarController.viewControllers) {
        if (vc.tabBarItem.tag == 3) {
            self.tabBarController.selectedViewController = vc;
            return;
        }
    }
}

- (void)onExportReport:(UIButton *)sender {
    (void)sender;
    HubLogStep("UI", "Export report button tapped");
    [[HubController shared] exportReport];
    [self refreshUI];
}

- (void)onRefresh:(UIButton *)sender {
    (void)sender;
    HubLogStep("UI", "Refresh device info tapped");
    HubController *c = [HubController shared];
    [c refreshDeviceInfo];
    [c refreshKernelInfo];
    [c refreshEscalationSummary];
    [c refreshRunnerDynamic];
    [self refreshUI];
}

@end

// ---------------------------------------------------------------------------
// Exploit tab: L6.1 runner
// ---------------------------------------------------------------------------

@interface HubExploitViewController : HubBaseViewController
@property (nonatomic, retain) UISegmentedControl *modeControl;
@property (nonatomic, retain) UIButton *runButton;
@property (nonatomic, retain) UIButton *stopButton;
@property (nonatomic, retain) UILabel *statusLabel;
@property (nonatomic, retain) UILabel *detailLabel;
@property (nonatomic, retain) UILabel *lastMessageLabel;
@property (nonatomic, retain) NSTimer *timer;
@end

@implementation HubExploitViewController

- (void)viewDidLoad {
    self.title = @"Exploit";
    self.tabBarItem = [[UITabBarItem alloc] initWithTitle:@"Exploit"
                                                     image:[UIImage systemImageNamed:@"bolt.fill"]
                                                       tag:1];
    [super viewDidLoad];
    self.timer = [NSTimer scheduledTimerWithTimeInterval:0.5
                                                  target:self
                                                selector:@selector(tick:)
                                                userInfo:nil
                                                 repeats:YES];
}

- (void)tick:(NSTimer *)t {
    (void)t;
    [[HubController shared] refreshRunnerDynamic];
    [self refreshUI];
}

- (void)buildUI {
    UIStackView *runner = [self addSectionTitle:@"DarkSword exploit runner (L6.1)"];

    UILabel *policy = HubMakeLabel(@"Auto-run OFF by default. Run requires an in-app confirmation alert. "
                                    @"Kernel work is refused when the panic guard is disabled, safe mode is on, "
                                    @"or the kernel state is poisoned.", HubMonoFont(12.0), HubDimColor());
    [runner addArrangedSubview:policy];

    self.modeControl = HUB_RET([[UISegmentedControl alloc] initWithItems:@[@"Auto", @"pe_v1", @"pe_v2"]]);
    self.modeControl.selectedSegmentIndex = 0;
    self.modeControl.translatesAutoresizingMaskIntoConstraints = NO;
    self.modeControl.backgroundColor = HubPanelColor();
    [self.modeControl setTitleTextAttributes:@{NSForegroundColorAttributeName: HubTextColor()}
                                    forState:UIControlStateNormal];
    [self.modeControl addTarget:self action:@selector(onModeChanged:) forControlEvents:UIControlEventValueChanged];
    [runner addArrangedSubview:self.modeControl];

    UILabel *modeNote = HubMakeLabel(@"Engine auto-selects pe_v1 on non-A18 (iPhone 11 Pro Max / A13) and pe_v2 on A18-class SoC. "
                                      @"On iOS 27.2 the kernel gate is closed (DarkSword patched at 26.1+): the runner "
                                      @"pre-checks compatibility and fails cleanly without calling the engine or hanging.",
                                      HubMonoFont(11.5), HubDimColor());
    [runner addArrangedSubview:modeNote];

    self.runButton = HubMakeButton(@"Run exploit", [UIColor systemRedColor], [UIColor whiteColor]);
    [self.runButton addTarget:self action:@selector(onRun:) forControlEvents:UIControlEventTouchUpInside];
    self.stopButton = HubMakeButton(@"Stop", HubPanelColor(), HubTextColor());
    [self.stopButton addTarget:self action:@selector(onStop:) forControlEvents:UIControlEventTouchUpInside];
    [runner addArrangedSubview:HubMakeRow(@[self.runButton, self.stopButton])];

    self.statusLabel = HubMakeLabel(@"idle (auto-run OFF)", HubMonoBold(14.0), HubAccentColor());
    [runner addArrangedSubview:self.statusLabel];

    self.lastMessageLabel = HubMakeLabel(@"", HubMonoFont(12.0), HubTextColor());
    [runner addArrangedSubview:self.lastMessageLabel];

    UIStackView *detail = [self addSectionTitle:@"Live engine telemetry"];
    self.detailLabel = HubMakeLabel(@"", HubMonoFont(11.5), HubTextColor());
    [detail addArrangedSubview:self.detailLabel];
}

- (void)refreshUI {
    HubController *c = [HubController shared];
    self.statusLabel.text = c.runnerStatusText ?: @"";
    self.lastMessageLabel.text = [NSString stringWithFormat:@"last message: %@", c.lastRunnerMessage ?: @""];
    self.detailLabel.text = c.runnerDetailText ?: @"";
    self.runButton.enabled = !c.running;
    self.stopButton.enabled = c.running;
    if (c.exploitDone) self.statusLabel.textColor = [UIColor systemGreenColor];
    else if ([c.runnerStatusText hasPrefix:@"unsupported"] || [c.runnerStatusText hasPrefix:@"incompatible"] ||
             [c.runnerStatusText hasPrefix:@"refused"] || [c.runnerStatusText hasPrefix:@"failed"])
        self.statusLabel.textColor = [UIColor systemOrangeColor];
    else if (c.running) self.statusLabel.textColor = [UIColor systemYellowColor];
    else self.statusLabel.textColor = HubAccentColor();
}

- (void)onModeChanged:(UISegmentedControl *)sender {
    (void)sender;
    HubLogStep("UI", "Exploit mode selected: %s", [[self selectedModeString] UTF8String]);
}

- (NSString *)selectedModeString {
    switch (self.modeControl.selectedSegmentIndex) {
        case 1: return @"pe_v1";
        case 2: return @"pe_v2";
        default: return @"auto";
    }
}

- (void)onRun:(UIButton *)sender {
    (void)sender;
    NSString *mode = [self selectedModeString];
    HubLogStep("UI", "Run exploit button tapped (mode=%s)", [mode UTF8String]);
    HubController *c = [HubController shared];
    if (hub_guard_is_disabled()) {
        HubLogStep("UI", "Run refused: hub_guard_is_disabled()");
        [self showAlertTitle:@"Panic guard disabled"
                     message:@"The panic guard tripped (3 launches without a proven success). "
                             @"Kernel work is refused. Remove Library/Application Support/hub_disable "
                             @"by hand to re-enable after investigating."];
        return;
    }
    if (hub_guard_is_safe_mode()) {
        HubLogStep("UI", "Run refused: safe mode enabled");
        [self showAlertTitle:@"Safe mode enabled"
                     message:@"Safe mode disables kernel paths. Turn safe mode off in the Probes tab first."];
        return;
    }
    if (kexploit_state_poisoned()) {
        HubLogStep("UI", "Run refused: kernel state poisoned");
        [self showAlertTitle:@"Kernel state poisoned"
                     message:@"A previous run left the kernel in a state the engine could not prove it restored. "
                             @"Reboot the device before running again."];
        return;
    }
    if (c.running) {
        HubLogStep("UI", "Run ignored: already running");
        return;
    }
    NSString *risk =
        @"This will attempt a kernel exploit (DarkSword) and sandbox escape. "
         "A mistake can panic or reboot the device, or corrupt kernel memory. "
         "This app writes no kernel changes to disk, but the device may restart. "
         "Only run on a test device you can restore. Continue?";
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Run kernel exploit?"
                                                                   message:risk
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel"
                                              style:UIAlertActionStyleCancel
                                            handler:^(UIAlertAction *a) {
        (void)a;
        HubLogStep("UI", "Exploit confirmation cancelled");
    }]];
    [alert addAction:[UIAlertAction actionWithTitle:@"Run"
                                              style:UIAlertActionStyleDestructive
                                            handler:^(UIAlertAction *a) {
        (void)a;
        HubLogStep("UI", "Exploit confirmation accepted (mode=%s)", [mode UTF8String]);
        [[HubController shared] runExploitWithMode:mode];
        [self refreshUI];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)onStop:(UIButton *)sender {
    (void)sender;
    HubLogStep("UI", "Stop button tapped");
    [[HubController shared] stopExploit];
    [self refreshUI];
}

@end

// ---------------------------------------------------------------------------
// Probes tab: L4 safe mode/export + L5.3 SSV panel + L5.4 per-test rows
// ---------------------------------------------------------------------------

@interface HubProbesViewController : HubBaseViewController
@property (nonatomic, retain) UISwitch *safeModeSwitch;
@property (nonatomic, retain) UILabel *safeModeLabel;
@property (nonatomic, retain) UILabel *ssvLabel;
@property (nonatomic, retain) UILabel *probeSummaryLabel;
@property (nonatomic, retain) UIStackView *probeRowsStack;
@property (nonatomic, retain) UILabel *l4ExportLabel;
@end

@implementation HubProbesViewController

- (void)viewDidLoad {
    self.title = @"Probes";
    self.tabBarItem = [[UITabBarItem alloc] initWithTitle:@"Probes"
                                                     image:[UIImage systemImageNamed:@"checkmark.shield.fill"]
                                                       tag:2];
    [super viewDidLoad];
}

- (void)buildUI {
    UIStackView *safe = [self addSectionTitle:@"Safe mode (L4.3)"];
    self.safeModeLabel = HubMakeLabel(@"Safe mode: OFF", HubMonoBold(13.0), HubTextColor());
    self.safeModeSwitch = HUB_RET([[UISwitch alloc] init]);
    self.safeModeSwitch.onTintColor = [UIColor systemOrangeColor];
    [self.safeModeSwitch addTarget:self action:@selector(onSafeMode:) forControlEvents:UIControlEventValueChanged];
    UIStackView *safeRow = HUB_RET([[UIStackView alloc] initWithArrangedSubviews:@[self.safeModeLabel, self.safeModeSwitch]]);
    safeRow.axis = UILayoutConstraintAxisHorizontal;
    safeRow.alignment = UIStackViewAlignmentCenter;
    safeRow.spacing = 12.0;
    [safe addArrangedSubview:safeRow];
    [safe addArrangedSubview:HubMakeLabel(@"Safe mode disables kernel-facing probes (hub_safe_mode flag in Application Support).",
                                           HubMonoFont(11.5), HubDimColor())];

    UIStackView *ssv = [self addSectionTitle:@"SSV bypass panel (L5.3)"];
    self.ssvLabel = HubMakeLabel(@"not run yet", HubMonoFont(11.5), HubTextColor());
    [ssv addArrangedSubview:self.ssvLabel];
    UIButton *ssvBtn = HubMakeButton(@"Run SSV panel (patch_sandbox_ext + before/after write test)",
                                     HubAccentColor(), [UIColor blackColor]);
    [ssvBtn addTarget:self action:@selector(onRunSSV:) forControlEvents:UIControlEventTouchUpInside];
    [ssv addArrangedSubview:ssvBtn];

    UIStackView *priv = [self addSectionTitle:@"Privilege escalation suite (L5.4)"];
    self.probeSummaryLabel = HubMakeLabel(@"not run yet", HubMonoFont(11.5), HubDimColor());
    [priv addArrangedSubview:self.probeSummaryLabel];
    self.probeRowsStack = HUB_RET([[UIStackView alloc] init]);
    self.probeRowsStack.axis = UILayoutConstraintAxisVertical;
    self.probeRowsStack.spacing = 6.0;
    self.probeRowsStack.alignment = UIStackViewAlignmentFill;
    [priv addArrangedSubview:self.probeRowsStack];
    UIButton *suiteBtn = HubMakeButton(@"Run suite (userspace always; kernel rows gated)",
                                       HubAccentColor(), [UIColor blackColor]);
    [suiteBtn addTarget:self action:@selector(onRunSuite:) forControlEvents:UIControlEventTouchUpInside];
    [priv addArrangedSubview:suiteBtn];

    UIStackView *l4 = [self addSectionTitle:@"L4 suite report export"];
    self.l4ExportLabel = HubMakeLabel(@"Export writes Library/Application Support/hub_suite_report.{json,txt} and opens the share sheet.",
                                       HubMonoFont(11.0), HubDimColor());
    [l4 addArrangedSubview:self.l4ExportLabel];
    UIButton *shareBtn = HubMakeButton(@"Export / Share suite report", HubPanelColor(), HubTextColor());
    [shareBtn addTarget:self action:@selector(onShareSuite:) forControlEvents:UIControlEventTouchUpInside];
    [l4 addArrangedSubview:shareBtn];
}

- (void)refreshUI {
    HubController *c = [HubController shared];
    BOOL safe = hub_guard_is_safe_mode() != 0;
    self.safeModeSwitch.on = safe;
    self.safeModeLabel.text = safe ? @"Safe mode: ON (kernel paths disabled)" : @"Safe mode: OFF";
    self.safeModeLabel.textColor = safe ? [UIColor systemOrangeColor] : HubTextColor();
    self.ssvLabel.text = c.ssvText ?: @"not run yet";
    self.probeSummaryLabel.text = c.probeSummaryText ?: @"not run yet";

    HubClearStack(self.probeRowsStack);
    for (NSDictionary *row in c.probeRows ?: @[]) {
        NSString *status = row[@"status"] ?: @"?";
        NSString *title = row[@"title"] ?: @"";
        NSString *ident = row[@"id"] ?: @"";
        NSString *detail = row[@"detail"] ?: @"";
        NSNumber *errnoNum = row[@"errno"];
        NSNumber *elapsed = row[@"elapsed_ms"];
        NSString *line = [NSString stringWithFormat:@"[%@] %@ (%@) — %@  [errno=%@, %@ms]",
                          status, title, ident, detail,
                          errnoNum ?: @0, elapsed ?: @0];
        UILabel *l = HubMakeLabel(line, HubMonoFont(11.0), HubStatusColor(status));
        [self.probeRowsStack addArrangedSubview:l];
    }
}

- (void)onSafeMode:(UISwitch *)sender {
    int enable = sender.isOn ? 1 : 0;
    HubLogStep("UI", "Safe mode toggle tapped -> %s", enable ? "ON" : "OFF");
    errno = 0;
    int rc = hub_guard_set_safe_mode(enable);
    if (rc != 0) {
        int e = errno;
        HubLogErrno("UI", e, "hub_guard_set_safe_mode(%d) failed", enable);
        sender.on = hub_guard_is_safe_mode() != 0;
        [self showAlertTitle:@"Safe mode write failed"
                     message:[NSString stringWithFormat:@"Could not update hub_safe_mode flag (errno %d: %s).",
                              e, strerror(e)]];
    } else {
        HubLogStep("UI", "safe mode flag updated -> %s", hub_guard_is_safe_mode() ? "ON" : "OFF");
        HubController *c = [HubController shared];
        [c refreshDeviceInfo];
        [c refreshEscalationSummary];
        [c runProbeSuite];
    }
    [self refreshUI];
}

- (void)onRunSSV:(UIButton *)sender {
    (void)sender;
    HubLogStep("UI", "Run SSV panel button tapped");
    [[HubController shared] runSsvPanel];
}

- (void)onRunSuite:(UIButton *)sender {
    (void)sender;
    HubLogStep("UI", "Run probe suite button tapped");
    [[HubController shared] runProbeSuite];
}

- (void)onShareSuite:(UIButton *)sender {
    (void)sender;
    HubLogStep("UI", "Export/Share L4 suite report tapped");
    NSArray *urls = [[HubController shared] exportSuiteReportFiles];
    if (!urls.count) {
        [self showAlertTitle:@"No suite report yet"
                     message:@"Run the probe suite first."];
        return;
    }
    UIActivityViewController *sheet = [[UIActivityViewController alloc] initWithActivityItems:urls
                                                                        applicationActivities:nil];
    sheet.popoverPresentationController.sourceView = self.view;
    sheet.popoverPresentationController.sourceRect = self.view.bounds;
    [self presentViewController:sheet animated:YES completion:nil];
}

@end

// ---------------------------------------------------------------------------
// Logs tab: L6.3 scrollable severity-colored stream + export
// ---------------------------------------------------------------------------

@interface HubLogViewController : UIViewController <UITextFieldDelegate>
@property (nonatomic, retain) UILabel *countsLabel;
@property (nonatomic, retain) UITextField *searchField;
@property (nonatomic, retain) UIButton *pauseButton;
@property (nonatomic, retain) UITextView *textView;
@property (nonatomic, retain) NSTimer *timer;
@property (nonatomic, retain) NSMutableData *snapshotData;
@property (nonatomic, assign, getter=isPaused) BOOL paused;
@end

@implementation HubLogViewController

- (void)viewDidLoad {
    self.title = @"Logs";
    self.tabBarItem = [[UITabBarItem alloc] initWithTitle:@"Logs"
                                                     image:[UIImage systemImageNamed:@"doc.text.fill"]
                                                       tag:3];
    [super viewDidLoad];
    self.view.backgroundColor = HubBgColor();

    self.countsLabel = HubMakeLabel(@"", HubMonoBold(12.0), HubTextColor());
    self.snapshotData = [NSMutableData dataWithLength:sizeof(hub_log_view_snapshot_t)];
    self.searchField = HUB_RET([[UITextField alloc] init]);
    self.searchField.placeholder = @"Search logs";
    self.searchField.accessibilityLabel = @"Search logs";
    self.searchField.font = [UIFont preferredFontForTextStyle:UIFontTextStyleBody];
    self.searchField.adjustsFontForContentSizeCategory = YES;
    self.searchField.borderStyle = UITextBorderStyleRoundedRect;
    self.searchField.clearButtonMode = UITextFieldViewModeWhileEditing;
    self.searchField.autocapitalizationType = UITextAutocapitalizationTypeNone;
    self.searchField.autocorrectionType = UITextAutocorrectionTypeNo;
    self.searchField.returnKeyType = UIReturnKeyDone;
    self.searchField.delegate = self;
    [self.searchField addTarget:self action:@selector(onSearchChanged:) forControlEvents:UIControlEventEditingChanged];

    self.pauseButton = HubMakeButton(@"Pause", HubPanelColor(), HubTextColor());
    self.pauseButton.accessibilityHint = @"Freeze the displayed log while the app keeps collecting entries.";
    [self.pauseButton addTarget:self action:@selector(onTogglePause:) forControlEvents:UIControlEventTouchUpInside];
    UIButton *latestBtn = HubMakeButton(@"Latest", HubPanelColor(), HubTextColor());
    latestBtn.accessibilityLabel = @"Scroll to latest visible entry";
    [latestBtn addTarget:self action:@selector(onLatest:) forControlEvents:UIControlEventTouchUpInside];
    UIButton *exportBtn = HubMakeButton(@"Export", HubAccentColor(), [UIColor blackColor]);
    exportBtn.accessibilityLabel = @"Export logs";
    exportBtn.accessibilityHint = @"Save the full log to Documents and Application Support.";
    [exportBtn addTarget:self action:@selector(onExport:) forControlEvents:UIControlEventTouchUpInside];

    UIStackView *top = HUB_RET([[UIStackView alloc] initWithArrangedSubviews:@[
        self.searchField, self.countsLabel, HubMakeRow(@[self.pauseButton, latestBtn, exportBtn])
    ]]);
    top.axis = UILayoutConstraintAxisVertical;
    top.spacing = 6.0;
    top.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:top];

    self.textView = HUB_RET([[UITextView alloc] init]);
    self.textView.editable = NO;
    self.textView.selectable = YES;
    self.textView.backgroundColor = HubPanelColor();
    self.textView.textColor = HubTextColor();
    self.textView.font = HubMonoFont(11.0);
    self.textView.layer.cornerRadius = 8.0;
    self.textView.alwaysBounceVertical = YES;
    self.textView.keyboardDismissMode = UIScrollViewKeyboardDismissModeOnDrag;
    self.textView.accessibilityLabel = @"Log entries";
    self.textView.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:self.textView];

    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [top.topAnchor constraintEqualToAnchor:safe.topAnchor constant:10.0],
        [top.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:12.0],
        [top.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-12.0],
        [self.textView.topAnchor constraintEqualToAnchor:top.bottomAnchor constant:8.0],
        [self.textView.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:12.0],
        [self.textView.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-12.0],
        [self.textView.bottomAnchor constraintEqualToAnchor:self.view.keyboardLayoutGuide.topAnchor constant:-10.0],
    ]];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    if (!self.isPaused) {
        hub_log_view_snapshot(self.snapshotData.mutableBytes);
        [self renderSnapshotFollowingTail:[self isNearTail]];
    }
}

- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    [self startLiveUpdates];
}

- (void)viewWillDisappear:(BOOL)animated {
    [super viewWillDisappear:animated];
    [self stopLiveUpdates];
    [self.searchField resignFirstResponder];
}

- (void)startLiveUpdates {
    if (self.isPaused || self.timer) return;
    self.timer = [NSTimer scheduledTimerWithTimeInterval:0.5
                                                  target:self
                                                selector:@selector(onLogTick:)
                                                userInfo:nil
                                                 repeats:YES];
}

- (void)stopLiveUpdates {
    [self.timer invalidate];
    self.timer = nil;
}

- (void)onLogTick:(NSTimer *)timer {
    (void)timer;
    if (self.textView.dragging || self.textView.decelerating || self.textView.selectedRange.length) return;
    const hub_log_view_snapshot_t *snapshot = self.snapshotData.bytes;
    if (hub_log_view_total() == snapshot->total) return;
    BOOL followsTail = [self isNearTail];
    hub_log_view_snapshot(self.snapshotData.mutableBytes);
    [self renderSnapshotFollowingTail:followsTail];
}

- (BOOL)isNearTail {
    CGFloat bottom = self.textView.contentSize.height - CGRectGetHeight(self.textView.bounds);
    return self.textView.contentOffset.y >= bottom - 24.0;
}

- (void)renderSnapshotFollowingTail:(BOOL)followsTail {
    const hub_log_view_snapshot_t *snapshot = self.snapshotData.bytes;
    NSString *query = [self.searchField.text stringByTrimmingCharactersInSet:
                       [NSCharacterSet whitespaceAndNewlineCharacterSet]];
    CGPoint oldOffset = self.textView.contentOffset;
    int displayed = 0;
    @autoreleasepool {
        NSMutableAttributedString *attr = HUB_RET([[NSMutableAttributedString alloc] init]);
        UIFont *font = HubMonoFont(12.0);
        for (int i = 0; i < snapshot->count; i++) {
            const char *line = snapshot->lines[i];
            NSString *entry = [NSString stringWithUTF8String:line];
            if (!entry) {
                entry = HUB_RET([[NSString alloc] initWithCString:line encoding:NSISOLatin1StringEncoding]);
            }
            if (query.length && ![entry localizedCaseInsensitiveContainsString:query]) continue;
            NSAttributedString *piece = HUB_RET([[NSAttributedString alloc]
                initWithString:[entry stringByAppendingString:@"\n"]
                    attributes:@{NSForegroundColorAttributeName: HubSeverityColor(entry),
                                 NSFontAttributeName: font}]);
            [attr appendAttributedString:piece];
            displayed++;
        }
        if (displayed == 0) {
            NSString *message = snapshot->count == 0 ? @"No logs yet." : @"No logs match your search.";
            [attr appendAttributedString:HUB_RET([[NSAttributedString alloc]
                initWithString:message attributes:@{NSForegroundColorAttributeName: HubDimColor(),
                                                     NSFontAttributeName: font}])];
        }
        self.textView.attributedText = attr;
    }

    NSString *state = self.isPaused ? @"Paused" : @"Live";
    NSString *status = query.length
        ? [NSString stringWithFormat:@"%@ · %d of %d lines", state, displayed, snapshot->count]
        : [NSString stringWithFormat:@"%@ · %d lines", state, snapshot->count];
    if (snapshot->overwritten || snapshot->truncated) {
        status = [status stringByAppendingFormat:@"\n%lu overwritten · %lu shortened",
                  snapshot->overwritten, snapshot->truncated];
    }
    self.countsLabel.text = status;

    if (followsTail && displayed > 0) {
        [self scrollToLatest];
    } else {
        [self.textView layoutIfNeeded];
        CGFloat bottom = MAX(0, self.textView.contentSize.height - CGRectGetHeight(self.textView.bounds));
        [self.textView setContentOffset:CGPointMake(0, MIN(oldOffset.y, bottom)) animated:NO];
    }
}

- (BOOL)textFieldShouldReturn:(UITextField *)textField {
    [textField resignFirstResponder];
    return YES;
}

- (void)onSearchChanged:(UITextField *)sender {
    (void)sender;
    [self.textView setContentOffset:CGPointZero animated:NO];
    [self renderSnapshotFollowingTail:NO];
}

- (void)onTogglePause:(UIButton *)sender {
    self.paused = !self.isPaused;
    [sender setTitle:self.isPaused ? @"Resume" : @"Pause" forState:UIControlStateNormal];
    sender.accessibilityHint = self.isPaused ? @"Show new log entries again."
                                             : @"Freeze the displayed log while the app keeps collecting entries.";
    if (self.isPaused) {
        [self stopLiveUpdates];
    } else {
        hub_log_view_snapshot(self.snapshotData.mutableBytes);
        [self startLiveUpdates];
    }
    [self renderSnapshotFollowingTail:!self.isPaused];
}

- (void)scrollToLatest {
    [self.textView scrollRangeToVisible:NSMakeRange(self.textView.attributedText.length, 0)];
}

- (void)onLatest:(UIButton *)sender {
    (void)sender;
    [self scrollToLatest];
}

- (void)onExport:(UIButton *)sender {
    (void)sender;
    HubLogStep("UI", "Export logs button tapped");
    BOOL saved = [[HubController shared] exportLogs];
    NSString *title = saved ? @"Logs saved" : @"Export incomplete";
    NSString *message = saved
        ? @"Saved hub.log in Documents and Library/Application Support."
        : @"The Hub could not save hub.log to both folders. Check the log for details.";
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:title
                                                                     message:message
                                                              preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

#if !__has_feature(objc_arc)
- (void)dealloc {
    [_timer invalidate];
    [_timer release];
    [_countsLabel release];
    [_searchField release];
    [_pauseButton release];
    [_textView release];
    [_snapshotData release];
    [super dealloc];
}
#endif

@end

// ---------------------------------------------------------------------------
// Crashes tab: L6.4 panic viewer
// ---------------------------------------------------------------------------

@interface HubCrashViewController : HubBaseViewController
@property (nonatomic, retain) UILabel *summaryLabel;
@property (nonatomic, retain) UILabel *dirsLabel;
@property (nonatomic, retain) UIStackView *rowsStack;
@property (nonatomic, retain) UILabel *pathLabel;
@end

@implementation HubCrashViewController

- (void)viewDidLoad {
    self.title = @"Crashes";
    self.tabBarItem = [[UITabBarItem alloc] initWithTitle:@"Crashes"
                                                     image:[UIImage systemImageNamed:@"exclamationmark.triangle.fill"]
                                                       tag:4];
    [super viewDidLoad];
}

- (void)buildUI {
    UIStackView *top = [self addSectionTitle:@"Crash / panic viewer (L6.4)"];
    self.summaryLabel = HubMakeLabel(@"not scanned yet", HubMonoBold(12.0), HubTextColor());
    [top addArrangedSubview:self.summaryLabel];
    UIButton *scan = HubMakeButton(@"Scan crash dirs", HubAccentColor(), [UIColor blackColor]);
    [scan addTarget:self action:@selector(onScan:) forControlEvents:UIControlEventTouchUpInside];
    UIButton *exportBtn = HubMakeButton(@"Export crash report", HubPanelColor(), HubTextColor());
    [exportBtn addTarget:self action:@selector(onExport:) forControlEvents:UIControlEventTouchUpInside];
    [top addArrangedSubview:HubMakeRow(@[scan, exportBtn])];

    UIStackView *dirs = [self addSectionTitle:@"Scanned directories"];
    self.dirsLabel = HubMakeLabel(@"", HubMonoFont(10.5), HubDimColor());
    [dirs addArrangedSubview:self.dirsLabel];

    UIStackView *rows = [self addSectionTitle:@"Parsed rows"];
    self.rowsStack = HUB_RET([[UIStackView alloc] init]);
    self.rowsStack.axis = UILayoutConstraintAxisVertical;
    self.rowsStack.spacing = 8.0;
    self.rowsStack.alignment = UIStackViewAlignmentFill;
    [rows addArrangedSubview:self.rowsStack];

    UIStackView *path = [self addSectionTitle:@"Export path"];
    self.pathLabel = HubMakeLabel(@"", HubMonoFont(11.0), HubDimColor());
    [path addArrangedSubview:self.pathLabel];
}

- (void)refreshUI {
    HubController *c = [HubController shared];
    self.summaryLabel.text = c.panicSummaryText ?: @"not scanned yet";
    self.dirsLabel.text = c.scannedCrashDirsText ?: @"";
    self.pathLabel.text = c.crashReportPath ?: @"";

    HubClearStack(self.rowsStack);
    NSArray *rows = c.panicRows ?: @[];
    if (rows.count == 0) {
        [self.rowsStack addArrangedSubview:HubMakeLabel(@"no crash/panic files found in scanned dirs",
                                                        HubMonoFont(11.0), HubDimColor())];
        return;
    }
    for (NSDictionary *row in rows) {
        NSString *kind = row[@"kind"] ?: @"UNKNOWN";
        NSString *name = row[@"file_name"] ?: @"";
        NSString *cve = row[@"cve"] ?: @"-";
        NSString *bb = row[@"bb"] ?: @"-";
        NSString *note = row[@"note"] ?: @"";
        NSString *sig = row[@"signature"] ?: @"";
        NSString *err = row[@"parse_error"] ?: @"";
        NSMutableString *text = [NSMutableString stringWithFormat:
            @"[%@] %@ — %@ / %@\n%@\n  sig: %@", kind, name, cve, bb, note, sig];
        if (err.length) [text appendFormat:@"\n  parse_error: %@", err];
        UILabel *l = HubMakeLabel(text, HubMonoFont(11.0), HubKindColor(kind));
        [self.rowsStack addArrangedSubview:l];
    }
}

- (void)onScan:(UIButton *)sender {
    (void)sender;
    HubLogStep("UI", "Scan crash dirs button tapped");
    [[HubController shared] scanPanics];
}

- (void)onExport:(UIButton *)sender {
    (void)sender;
    HubLogStep("UI", "Export crash report button tapped");
    [[HubController shared] exportCrashReport];
    [self refreshUI];
}

@end

// ---------------------------------------------------------------------------
// root tab bar
// ---------------------------------------------------------------------------

@interface HubTabBarController : UITabBarController <UITabBarControllerDelegate>
@end

@implementation HubTabBarController
- (void)viewDidLoad {
    [super viewDidLoad];
    self.delegate = self;
}
- (void)tabBarController:(UITabBarController *)tabBarController
 didSelectViewController:(UIViewController *)viewController {
    (void)tabBarController;
    HubLogStep("UI", "tab selected: %s (tag=%ld)",
               [viewController.title UTF8String] ?: "(nil)",
               (long)viewController.tabBarItem.tag);
}
@end

UIViewController *HubCreateRootViewController(void) {
    HubTabBarController *tab = HUB_RET([[HubTabBarController alloc] init]);
    HubDeviceViewController *device = HUB_RET([[HubDeviceViewController alloc] init]);
    HubExploitViewController *exploit = HUB_RET([[HubExploitViewController alloc] init]);
    HubProbesViewController *probes = HUB_RET([[HubProbesViewController alloc] init]);
    HubLogViewController *logs = HUB_RET([[HubLogViewController alloc] init]);
    HubCrashViewController *crashes = HUB_RET([[HubCrashViewController alloc] init]);
    tab.viewControllers = @[device, exploit, probes, logs, crashes];
    tab.tabBar.tintColor = HubAccentColor();
    tab.tabBar.unselectedItemTintColor = HubDimColor();
    tab.tabBar.barTintColor = HubPanelColor();
    if (@available(iOS 15.0, *)) {
        UITabBarAppearance *appearance = [[UITabBarAppearance alloc] init];
        [appearance configureWithOpaqueBackground];
        appearance.backgroundColor = HubPanelColor();
        tab.tabBar.standardAppearance = appearance;
        tab.tabBar.scrollEdgeAppearance = appearance;
    }
    return tab;
}
