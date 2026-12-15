// lightshield.xm — W0lfSword tweak template
// Ported from forcequitOS/Lightshield (MIT, Copyright 2026 Taj / forcequitOS).
// Upstream: https://github.com/forcequitOS/Lightshield
//
// Lightweight Lockdown Mode alternative for WebKit: disables JIT (and thus
// WebAssembly below iOS 18.4) system-wide by hooking
// _WKProcessPoolConfiguration. Target bundle: com.apple.WebKit.
//
// Port note: upstream reads its preference file after applying a libSandy
// sandbox profile. This template uses CFPreferences (cfprefsd) instead so the
// catalog build needs no libSandy dependency. Preference domain:
// cc.forcequit.lightshield, key "enabled" (default true).

#import <Foundation/Foundation.h>

@interface _WKProcessPoolConfiguration : NSObject
- (void)setJITEnabled:(BOOL)enabled;
@end

static BOOL gLightshieldEnabled = YES;

#define LIGHTSHIELD_LOG(fmt, ...) NSLog(@"[W0lfSword] lightshield: " fmt, ##__VA_ARGS__)

%hook _WKProcessPoolConfiguration

- (id)init {
    id result = %orig;
    if (result && gLightshieldEnabled) {
        [result setJITEnabled:NO];
        LIGHTSHIELD_LOG("init -> JIT disabled");
    }
    return result;
}

- (void)setJITEnabled:(BOOL)jitEnabled {
    if (gLightshieldEnabled) {
        LIGHTSHIELD_LOG("setJITEnabled -> NO");
        %orig(NO);
    } else {
        %orig(jitEnabled);
    }
}

%end

%ctor {
    CFPropertyListRef value = CFPreferencesCopyAppValue(
        CFSTR("enabled"), CFSTR("cc.forcequit.lightshield"));
    if (value) {
        if (CFGetTypeID(value) == CFBooleanGetTypeID()) {
            gLightshieldEnabled = CFBooleanGetValue((CFBooleanRef)value);
        }
        CFRelease(value);
    }
    LIGHTSHIELD_LOG("loaded — JIT %s", gLightshieldEnabled ? "disabled" : "enabled");
}
