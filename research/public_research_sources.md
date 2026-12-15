# Public sources for W0lfSword diagnostics and compatibility

Source review on 2026-12-14. Use this guide with the linked roadmap items and local fixtures. For each new evidence row, record the upstream URL, retrieval date, release or source revision, and the precise product or build the claim applies to.

## Apple advisory snapshots and patch tracking · REFRESH.3

| Source | What to use it for |
| --- | --- |
| [Apple security releases](https://support.apple.com/en-us/100100) | The release date, product eligibility, and links to individual advisories. The index also identifies some updates with no published CVE entries. |
| [iOS and iPadOS 27.3](https://support.apple.com/en-us/150141) · [iOS and iPadOS 26.7.4](https://support.apple.com/en-us/150142) | Same-date, separate-branch fixtures. Store the release and affected hardware wording with each advisory assertion. |
| [Apple Background Security Improvements](https://support.apple.com/en-us/102657) | Model separately delivered security updates and their base OS requirements. |
| [CVE List V5](https://github.com/CVEProject/cvelistV5) · [CVE JSON format](https://cveproject.github.io/cve-schema/schema/docs/) | CVE Program records, publisher metadata, and the structured schema. Retain the record state, including rejected records. |
| [NVD Vulnerability API](https://nvd.nist.gov/developers/vulnerabilities) | Optional NVD analysis and enrichment. Preserve missing fields and source attribution. |
| [CISA KEV data and schema](https://github.com/cisagov/kev-data) | CISA's maintained mirror supplies JSON, CSV, and a schema. Use the CVE ID to join membership and keep it separate from per-branch fix information. |
| [HTTP conditional requests](https://www.rfc-editor.org/rfc/rfc9110.html#name-conditional-requests) | Conditional refresh with `ETag` or `Last-Modified`. A `304` can confirm the cached representation is current without replacing its bytes. |

**Handoff.** Start from the [catalog](cve_catalog.tsv) and [host reader](../scripts/apple_cve_db.py). Treat a product's advertised availability, an advisory's published fix, and a specific build's local runtime result as different observations. Keep both the last attempted refresh and last successful refresh. Record the source digest so revised advisory wording can be traced. Test same-date branch releases, an advisory revision, an empty published list, a malformed response, and offline reads from the last successful cache.

## Firmware inventory and compatibility evidence · E1.1 and REFRESH.2

| Source | What to use it for |
| --- | --- |
| [ipsw metadata guide](https://blacktop.github.io/ipsw/docs/guides/info/) · [ipsw releases](https://github.com/blacktop/ipsw/releases) | Inspect a local archive and compare its version, build, and supported device metadata. Record the parser version alongside any output fixture. |
| [Apple secure software updates](https://support.apple.com/en-lamr/guide/security/secf683e0b36/web) | Understand the relationship between an archive on disk and Apple's separate installation authorization process. |
| [Apple Memory Integrity Enforcement](https://security.apple.com/blog/memory-integrity-enforcement/) | Attribute mitigation coverage to the hardware Apple identifies. Preserve the OS build and hardware independently in local records. |
| [Apple Lockdown Mode](https://support.apple.com/en-us/105120) | Explain user-facing restrictions that may affect diagnostics or whether a wired connection can be established. |

**Handoff.** Use the [compatibility report](../scripts/doctor_report.py) as the local reference for product/build identity and unknown states. Inventory evidence from `BuildManifest.plist` can establish that a product/build is listed in an archive. Record current signing and observed runtime support as separate fields when there is evidence for them. Fixture cases include multiple product types in one manifest, multiple build identities for one product, and a ZIP with no usable manifest.

## Crash, log, and resource diagnostics · REFRESH.1, L6.3, L6.4 and W0lfTerm

| Source | What to use it for |
| --- | --- |
| [Apple crash and device log overview](https://developer.apple.com/documentation/xcode/diagnosing-issues-using-crash-reports-and-device-logs) | Decide what type of report was collected and whether it is useful for the issue at hand. |
| [Apple crash report JSON](https://developer.apple.com/documentation/xcode/interpreting-the-json-format-of-a-crash-report) · [Apple jetsam reports](https://developer.apple.com/documentation/xcode/identifying-high-memory-use-with-jetsam-event-reports) | Interpret fields with the report type in view. Include independent fixtures for app crashes, memory-pressure termination, and system panics. |
| [Apple MetricKit](https://developer.apple.com/documentation/metrickit) · [Apple logging privacy](https://developer.apple.com/documentation/os/generating-log-messages-from-your-code) | App-level resource measurements and privacy-aware logging for support diagnostics. |
| [libimobiledevice crash report manual](https://github.com/libimobiledevice/libimobiledevice/blob/master/docs/idevicecrashreport.1) | Verify the collector's `--keep` contract when reviewing USB import code. |
| [Apple device trust prompt](https://support.apple.com/en-ie/109054) | Distinguish the device's pairing decision from host-tool availability when writing troubleshooting and error states. |
| [pymobiledevice3 project](https://github.com/doronz88/pymobiledevice3) · [release history](https://github.com/doronz88/pymobiledevice3/releases) | Check CLI capabilities against the installed version before using the optional backend. |

**Handoff.** Compare [USB collection](../scripts/panic_usb.py), [redacted bundle export](../scripts/panic_triage_bundle.py), and the [Hub parser](../pocs/hub_shell/hub_panic.c). Distinguish source reports from generated summaries. Record report type, parser version, and whether a classification came from structured fields or a fallback. Use scrubbed or synthetic fixtures for truncated input, missing fields, and source reports that differ only in optional metadata. Keep raw device identifiers and user data out of shareable examples.

## Authorized mobile forensics · REFRESH.4

| Source | What to use it for |
| --- | --- |
| [MVT introduction and limitations](https://docs.mvt.re/en/stable/introduction/) | Authorized analysis scope and limitations of public indicators. |
| [MVT backup result documentation](https://docs.mvt.re/en/stable/ios/backup/check/) | Expected JSON outputs and the difference between extraction results and indicator hits. |
| [MVT indicator documentation](https://docs.mvt.re/en/stable/iocs/) · [MVT indicator collection](https://github.com/mvt-project/mvt-indicators) | Record an indicator source, source revision or digest, and scan date with each imported result set. |
| [Apple Security Bounty](https://security.apple.com/bounty/) | Apple's official channel for reporting newly discovered Apple security or privacy issues. |

**Handoff.** Import already generated outputs and record coverage alongside any findings. A run with zero matches can show “No matching indicators reported.” Use a distinct state for unavailable indicators, missing module output, or incomplete analysis. Use synthetic examples for all of those cases plus a positive match. Omit backup paths, device IDs, and personal records from summaries that may be shared.

## CLI and app accessibility

| Source | What to use it for |
| --- | --- |
| [Command Line Interface Guidelines](https://clig.dev/) · [NO_COLOR convention](https://no-color.org/) | Human-readable defaults, concise help, output that works in pipes, and colors that users can turn off. |
| [Apple Dynamic Type guide](https://developer.apple.com/documentation/uikit/scaling-fonts-automatically) · [Typography](https://developer.apple.com/design/human-interface-guidelines/typography) | Test small and large text sizes, including custom monospaced fonts and scrolling text. |
| [UIKit Reduce Motion](https://developer.apple.com/documentation/uikit/uiaccessibility/isreducemotionenabled) | Test animation behavior with system accessibility settings. |
| [Apple accessibility test guidance](https://developer.apple.com/documentation/accessibility/performing-accessibility-testing-for-your-app?language=obj_8) · [Keyboard and system accessibility checks](https://developer.apple.com/documentation/accessibility/testing-system-accessibility-features-in-your-app) | Build a device test matrix for tasks people perform with assistive technologies or an external keyboard. |

**Handoff.** Exercise CLI help in a narrow PTY, a dumb terminal, and a redirected pipeline. For Hub and W0lfTerm, verify VoiceOver focus, Dynamic Type, and hardware keyboard interaction on a device with a synthetic transcript.
