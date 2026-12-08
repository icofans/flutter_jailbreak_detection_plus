# flutter_jailbreak_detection_plus

Flutter device-security detection plugin.

Android uses [RootBeer](https://github.com/scottyab/rootbeer), while iOS uses
[IOSSecuritySuite](https://github.com/securing/IOSSecuritySuite) to expose
jailbreak, debugger, emulator, proxy/VPN, reverse-engineering, runtime-hook,
file-integrity, Mach-O and related checks.

## Requirements

- Flutter 3.27 or newer (Dart 3.6.2+)
- Android: minSdk 21+
- iOS: 12.0+ with CocoaPods or Swift Package Manager

## Getting Started

```dart
import 'package:flutter_jailbreak_detection_plus/flutter_jailbreak_detection_plus.dart';

final jailbroken = await FlutterJailbreakDetectionPlus.amIJailbroken();
if (jailbroken) {
  // Apply the security policy required by your product.
}
```

For diagnostics, use a detailed result instead of only a boolean:

```dart
final result =
    await FlutterJailbreakDetectionPlus.amIJailbrokenWithFailedChecks();

debugPrint('jailbroken: ${result.jailbroken}');
for (final failed in result.failedChecks) {
  debugPrint('${failed.check.name}: ${failed.failMessage}');
}
```

Detect `DYLD_INSERT_LIBRARIES` and unexpected loaded images early in startup:

```dart
final injection =
    await FlutterJailbreakDetectionPlus.detectDYLDInsertLibraries();
if (injection.detected) {
  logger.warning(injection.configuredLibraries);
  logger.warning(injection.unexpectedLoadedImages);
}
```

## API

### Compatibility getters

| Getter | Android | iOS |
| --- | --- | --- |
| `jailbroken` | RootBeer root detection | IOSSecuritySuite jailbreak detection |
| `developerMode` | Android developer options | iOS simulator detection |

These getters remain compatible with previous releases. If the platform
returns no value, they return `true` (fail closed). `developerMode` has
different semantics on each platform; use `amIRunInEmulator` for an explicit
iOS simulator check.

### Jailbreak, debugger and emulator

```dart
final jailbroken = await FlutterJailbreakDetectionPlus.amIJailbroken();

final messageResult =
    await FlutterJailbreakDetectionPlus.amIJailbrokenWithFailMessage();
logger.warning(messageResult.failMessage);

final detailedResult =
    await FlutterJailbreakDetectionPlus.amIJailbrokenWithFailedChecks();

final simulator =
    await FlutterJailbreakDetectionPlus.amIRunInEmulator();
final debugged = await FlutterJailbreakDetectionPlus.amIDebugged();
final unexpectedParent =
    await FlutterJailbreakDetectionPlus.isParentPidUnexpected();

// Hardening action: deny debugger attachment.
await FlutterJailbreakDetectionPlus.denyDebugger();
```

| Method | Android | iOS |
| --- | --- | --- |
| `amIJailbroken` | RootBeer root detection | Jailbreak detection |
| `amIJailbrokenWithFailMessage` | Unsupported | Jailbreak status and diagnostics |
| `amIJailbrokenWithFailedChecks` | Unsupported | Jailbreak status and typed failed checks |
| `amIRunInEmulator` | Unsupported | Simulator detection |
| `amIDebugged` | Unsupported | Debugger detection |
| `denyDebugger` | Unsupported | Deny debugger attachment |
| `isParentPidUnexpected` | Unsupported | Unexpected parent-process detection |
| `detectDYLDInsertLibraries` | Unsupported | `DYLD_INSERT_LIBRARIES`, matched images and unexpected loaded images |

### File integrity

```dart
final result = await FlutterJailbreakDetectionPlus.amITampered([
  const FileIntegrityCheck.bundleID('com.example.app'),
  const FileIntegrityCheck.mobileProvision('<sha256>'),
  const FileIntegrityCheck.machO('MyDylib', '<sha256>'),
]);

if (result.tampered) {
  logger.warning('Tamper checks hit: ${result.hitChecks}');
}
```

`FileIntegrityCheck.machO` only works for an arm64 dynamic library. Generate
the expected `embedded.mobileprovision` hash with:

```sh
shasum -a 256 /path/to/embedded.mobileprovision
```

### Reverse engineering, hooks, proxy and Lockdown Mode

```dart
final reverseEngineered =
    await FlutterJailbreakDetectionPlus.amIReverseEngineered();

final reverseStatus = await FlutterJailbreakDetectionPlus
    .amIReverseEngineeredWithFailedChecks();

final runtimeHooked =
    await FlutterJailbreakDetectionPlus.amIRuntimeHooked(
  dyldAllowList: const ['IOSSecuritySuite', 'MyApp'],
  detectionClass: 'SecurityProbe',
  selectorName: 'validateToken:',
  isClassMethod: false,
);

final proxied = await FlutterJailbreakDetectionPlus.amIProxied(
  considerVPNConnectionAsProxy: true,
);

final lockdownMode =
    await FlutterJailbreakDetectionPlus.amIInLockdownMode();
```

`amIRuntimeHooked` requires an Objective-C visible class and selector. Use
`@objc` for a Swift type before passing its Objective-C runtime name.
`amIInLockdownMode` requires iOS 16 or newer.

### Mach-O, dynamic libraries and watchpoints

```dart
final hash = await FlutterJailbreakDetectionPlus.getMachOFileHashValue(
  imageName: 'MyDylib',
);

final dylibs =
    await FlutterJailbreakDetectionPlus.findLoadedDylibs();

final watched = await FlutterJailbreakDetectionPlus.hasWatchpoint();

await FlutterJailbreakDetectionPlus.denySymbolHook('abort');

final msHooked =
    await FlutterJailbreakDetectionPlus.amIMSHookedBySymbol('dlsym');
final restored =
    await FlutterJailbreakDetectionPlus.denyMSHookBySymbol('dlsym');
final breakpoint =
    await FlutterJailbreakDetectionPlus.hasBreakpointAtSymbol(
  'dlsym',
  functionSize: 64,
);
```

`detectDYLDInsertLibraries` reads the process environment and scans loaded
dyld images. iOS may restrict or clear the environment variable, so a false
result does not prove that injection is absent. Run it as early as possible
and combine it with the jailbreak and reverse-engineering checks.

These experimental hardening/integrity capabilities are available only on
iOS arm64. `findLoadedDylibs` reads `LC_LOAD_DYLIB` and
`LC_LOAD_WEAK_DYLIB` declarations from the selected Mach-O image; it does
not read `DYLD_INSERT_LIBRARIES` and does not necessarily return every
currently loaded image. `getMachOFileHashValue` and `findLoadedDylibs`
return `null` when IOSSecuritySuite cannot inspect the requested image.

## Platform errors

Modern methods fail fast and throw [PlatformException] where applicable:

| Code | Meaning |
| --- | --- |
| `unsupported` | The capability is unavailable on the current platform or OS version |
| `invalid_arguments` | Native validation failed |
| `invalid_response` | The platform returned no required boolean value |

Pointer-based APIs that require an arbitrary native address or Mach-O image
header are not exposed directly. The symbol-based MSHook and breakpoint APIs
resolve the function address in native code using `dlsym`, so Dart only passes
the symbol name. Per-image `denySymbolHook` still requires native image
addresses and is not exposed.

## iOS setup

IOSSecuritySuite's jailbreak URL-scheme check requires the consuming app's
`ios/Runner/Info.plist` to declare:

```xml
<key>LSApplicationQueriesSchemes</key>
<array>
  <string>undecimus</string>
  <string>sileo</string>
  <string>zbra</string>
  <string>filza</string>
</array>
```

Without these schemes, the URL-scheme portion of jailbreak detection may be
incomplete.

## Security considerations

Detection results are signals, not proof. Combine them with server-side
controls and a product-specific response policy. Do not expose detailed
diagnostics to untrusted clients in production.

IOSSecuritySuite has its own license and commercial-use terms. Review its
license before shipping.
