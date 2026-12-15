#import "AppDelegate.h"

// W0lfSword Hub shell app delegate.
//
// All engine/probe/runner logic lives in HubController (shared model); the UI is
// the programmatic UIKit tab bar built by HubUI. AppDelegate only owns the
// window and the background log flush.
#import "HubController.h"
#import "HubUI.h"

@implementation AppDelegate

- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    (void)application;
    (void)launchOptions;

    [[HubController shared] bootstrap];
    HubLogStep("BOOT", "launchOptions count=%lu", (unsigned long)launchOptions.count);

    self.window = [[UIWindow alloc] initWithFrame:[[UIScreen mainScreen] bounds]];
    self.window.rootViewController = HubCreateRootViewController();
    [self.window makeKeyAndVisible];
    return YES;
}

- (void)applicationDidEnterBackground:(UIApplication *)application {
    (void)application;
    HubLogStep("APP", "entered background: flushing verbose log");
    [[HubController shared] exportLogsQuiet];
}

- (void)applicationWillTerminate:(UIApplication *)application {
    (void)application;
    HubLogStep("APP", "will terminate: flushing verbose log");
    [[HubController shared] exportLogsQuiet];
}

@end
