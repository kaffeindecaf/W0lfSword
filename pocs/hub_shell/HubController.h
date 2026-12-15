#ifndef W0LFSWORD_HUB_CONTROLLER_H
#define W0LFSWORD_HUB_CONTROLLER_H

#import <Foundation/Foundation.h>

#ifdef __cplusplus
extern "C" {
#endif

// Super-verbose trace helpers: every app line goes through TweakLog -> the
// app's hook ring (timestamped verbose ring -> Documents/hub.log + App Support).
void HubLogStep(const char *step, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));
void HubLogErrno(const char *step, int err, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));

NSString *HubISO8601Now(void);

#ifdef __cplusplus
}
#endif

extern NSString *const HubControllerDidChangeNotification;

@interface HubController : NSObject

@property (nonatomic, readonly) NSString *documentsDir;
@property (nonatomic, readonly) NSString *appSupportDir;
@property (nonatomic, readonly) NSString *documentsLogPath;
@property (nonatomic, readonly) NSString *appSupportLogPath;
@property (nonatomic, readonly) NSString *reportPath;
@property (nonatomic, readonly) NSString *crashDir;
@property (nonatomic, readonly) NSString *crashReportPath;
@property (nonatomic, readonly) NSString *launchISO;
@property (nonatomic, readonly) NSString *buildType;
@property (nonatomic, readonly) NSString *deviceInfoText;
@property (nonatomic, readonly) NSString *testMatrixText;
@property (nonatomic, readonly) NSString *kernelInfoText;
@property (nonatomic, readonly) NSString *compatibilityText;
@property (nonatomic, readonly) NSString *escalationSummaryText;
@property (nonatomic, readonly) NSString *ssvText;
@property (nonatomic, readonly) NSString *probeSummaryText;
@property (nonatomic, readonly) NSArray *probeRows;       // NSDictionary rows
@property (nonatomic, readonly) NSString *panicSummaryText;
@property (nonatomic, readonly) NSArray *panicRows;       // NSDictionary rows
@property (nonatomic, readonly) NSString *runnerStatusText;
@property (nonatomic, readonly) NSString *runnerDetailText;
@property (nonatomic, readonly) NSString *lastRunnerMessage;
@property (nonatomic, readonly) NSString *scannedCrashDirsText;
@property (atomic, readonly) BOOL running;
@property (atomic, readonly) BOOL stopRequested;
@property (nonatomic, readonly) BOOL exploitDone;
@property (nonatomic, readonly) BOOL guardDisabled;
@property (nonatomic, readonly) BOOL ssvActive;
@property (nonatomic, readonly) NSDictionary *deviceInfo;
@property (nonatomic, readonly) NSDictionary *offsetsInfo;
@property (nonatomic, readonly) NSDictionary *kernelInfo;
@property (nonatomic, readonly) NSDictionary *ssvState;
@property (nonatomic, readonly) NSDictionary *runnerState;
@property (nonatomic, readonly) NSDictionary *compatibility;

+ (instancetype)shared;

- (void)bootstrap;
- (void)refreshDeviceInfo;
- (void)refreshKernelInfo;
- (void)refreshEscalationSummary;
- (void)refreshRunnerDynamic;
- (void)refreshPanicSummary;

- (void)runExploitWithMode:(NSString *)mode; // @"auto", @"pe_v1", @"pe_v2"
- (void)stopExploit;
- (void)runProbeSuite;
- (void)runSsvPanel;
- (BOOL)exportLogs;          // explicit UI export (logs action)
- (void)exportLogsQuiet;
- (void)exportReport;
- (void)scanPanics;
- (void)exportCrashReport;
- (NSArray *)exportSuiteReportFiles; // L4.4: write + return URLs for share sheet

@end

#endif /* W0LFSWORD_HUB_CONTROLLER_H */
