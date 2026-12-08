import CFNetwork
import Darwin
import Flutter
import Foundation
import MachO
import IOSSecuritySuite

/// Shared MethodChannel implementation backed by IOSSecuritySuite.
final class IOSSecuritySuiteMethodHandler {
  static func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    switch call.method {
    case "jailbroken", "amIJailbroken":
      result(IOSSecuritySuite.amIJailbroken())
    case "amIJailbrokenWithFailMessage":
      let status = IOSSecuritySuite.amIJailbrokenWithFailMessage()
      result([
        "jailbroken": status.jailbroken,
        "failMessage": status.failMessage,
        "failedChecks": [],
      ])
    case "amIJailbrokenWithFailedChecks":
      let status = IOSSecuritySuite.amIJailbrokenWithFailedChecks()
      result([
        "jailbroken": status.jailbroken,
        "failMessage": status.failedChecks.map { $0.failMessage }.joined(separator: ", "),
        "failedChecks": status.failedChecks.map(failedCheckMap),
      ])
    case "developerMode", "amIRunInEmulator":
      result(IOSSecuritySuite.amIRunInEmulator())
    case "detectDYLDInsertLibraries":
      handleDYLDInsertLibraries(result)
    case "amIDebugged":
      result(IOSSecuritySuite.amIDebugged())
    case "denyDebugger":
      IOSSecuritySuite.denyDebugger()
      result(nil)
    case "isParentPidUnexpected":
      result(IOSSecuritySuite.isParentPidUnexpected())
    case "amITampered":
      handleTampered(call, result: result)
    case "amIReverseEngineered":
      result(IOSSecuritySuite.amIReverseEngineered())
    case "amIReverseEngineeredWithFailedChecks":
      let status = IOSSecuritySuite.amIReverseEngineeredWithFailedChecks()
      result([
        "reverseEngineered": status.reverseEngineered,
        "failMessage": status.failedChecks.map { $0.failMessage }.joined(separator: ", "),
        "failedChecks": status.failedChecks.map(failedCheckMap),
      ])
    case "amIRuntimeHooked":
      handleRuntimeHook(call, result: result)
    case "amIProxied":
      let arguments = call.arguments as? [String: Any] ?? [:]
      let considerVPN = arguments["considerVPNConnectionAsProxy"] as? Bool ?? false
      result(isProxied(considerVPNConnectionAsProxy: considerVPN))
    case "amIInLockdownMode":
      if #available(iOS 16.0, *) {
        result(IOSSecuritySuite.amIInLockdownMode())
      } else {
        unsupported("amIInLockdownMode requires iOS 16 or newer.", result)
      }
    case "denySymbolHook":
      handleDenySymbolHook(call, result: result)
    case "amIMSHookedBySymbol":
      handleMSHookedBySymbol(call, result: result)
    case "denyMSHookBySymbol":
      handleDenyMSHookBySymbol(call, result: result)
    case "hasBreakpointAtSymbol":
      handleBreakpointAtSymbol(call, result: result)
    case "getMachOFileHashValue":
      handleMachOHash(call, result: result)
    case "findLoadedDylibs":
      handleLoadedDylibs(call, result: result)
    case "hasWatchpoint":
      handleWatchpoint(result)
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  private static func handleTampered(
    _ call: FlutterMethodCall,
    result: @escaping FlutterResult
  ) {
    guard
      let arguments = call.arguments as? [String: Any],
      let rawChecks = arguments["checks"] as? [[String: Any]]
    else {
      invalidArguments("amITampered expects checks as a list of maps.", result)
      return
    }

    var checks: [FileIntegrityCheck] = []
    for rawCheck in rawChecks {
      switch rawCheck["type"] as? String {
      case "bundleID":
        guard let expected = rawCheck["expectedBundleId"] as? String else {
          invalidArguments("bundleID check requires expectedBundleId.", result)
          return
        }
        checks.append(.bundleID(expected))
      case "mobileProvision":
        guard let expected = rawCheck["expectedSha256"] as? String else {
          invalidArguments("mobileProvision check requires expectedSha256.", result)
          return
        }
        checks.append(.mobileProvision(expected))
      case "machO":
        guard
          let imageName = rawCheck["imageName"] as? String,
          let expected = rawCheck["expectedSha256"] as? String
        else {
          invalidArguments(
            "machO check requires imageName and expectedSha256.",
            result
          )
          return
        }
        checks.append(.machO(imageName, expected))
      default:
        invalidArguments("Unknown FileIntegrityCheck type.", result)
        return
      }
    }

    let status = IOSSecuritySuite.amITampered(checks)
    result([
      "tampered": status.result,
      "hitChecks": status.hitChecks.map(fileIntegrityCheckMap),
    ])
  }

  private static func handleRuntimeHook(
    _ call: FlutterMethodCall,
    result: @escaping FlutterResult
  ) {
    guard
      let arguments = call.arguments as? [String: Any],
      let dyldAllowList = arguments["dyldAllowList"] as? [String],
      let className = arguments["detectionClass"] as? String,
      let selectorName = arguments["selector"] as? String,
      let isClassMethod = arguments["isClassMethod"] as? Bool,
      let detectionClass = NSClassFromString(className)
    else {
      invalidArguments(
        "amIRuntimeHooked expects dyldAllowList, an Objective-C detectionClass, selector and isClassMethod.",
        result
      )
      return
    }

    result(
      IOSSecuritySuite.amIRuntimeHooked(
        dyldAllowList: dyldAllowList,
        detectionClass: detectionClass,
        selector: NSSelectorFromString(selectorName),
        isClassMethod: isClassMethod
      )
    )
  }

  private static func handleMSHookedBySymbol(
    _ call: FlutterMethodCall,
    result: @escaping FlutterResult
  ) {
    guard let functionAddress = resolvedFunctionAddress(call, result: result) else {
      return
    }

    #if arch(arm64)
    result(IOSSecuritySuite.amIMSHooked(functionAddress))
    #else
    unsupported("amIMSHookedBySymbol is available only on iOS arm64.", result)
    #endif
  }

  private static func handleDenyMSHookBySymbol(
    _ call: FlutterMethodCall,
    result: @escaping FlutterResult
  ) {
    guard let functionAddress = resolvedFunctionAddress(call, result: result) else {
      return
    }

    #if arch(arm64)
    result(IOSSecuritySuite.denyMSHook(functionAddress) != nil)
    #else
    unsupported("denyMSHookBySymbol is available only on iOS arm64.", result)
    #endif
  }

  private static func handleBreakpointAtSymbol(
    _ call: FlutterMethodCall,
    result: @escaping FlutterResult
  ) {
    guard let functionAddress = resolvedFunctionAddress(call, result: result) else {
      return
    }
    guard let arguments = call.arguments as? [String: Any] else {
      invalidArguments("hasBreakpointAtSymbol expects a map argument.", result)
      return
    }

    var functionSize: vm_size_t?
    if let rawFunctionSize = arguments["functionSize"] as? Int {
      guard rawFunctionSize >= 0 else {
        invalidArguments("functionSize must be greater than or equal to 0.", result)
        return
      }
      functionSize = vm_size_t(rawFunctionSize)
    } else if let rawFunctionSize = arguments["functionSize"],
      !(rawFunctionSize is NSNull) {
      invalidArguments("functionSize must be an integer or null.", result)
      return
    }

    #if arch(arm64)
    result(
      IOSSecuritySuite.hasBreakpointAt(
        functionAddress,
        functionSize: functionSize
      )
    )
    #else
    unsupported("hasBreakpointAtSymbol is available only on iOS arm64.", result)
    #endif
  }

  private static func resolvedFunctionAddress(
    _ call: FlutterMethodCall,
    result: @escaping FlutterResult
  ) -> UnsafeMutableRawPointer? {
    guard
      let arguments = call.arguments as? [String: Any],
      let symbol = arguments["symbol"] as? String,
      !symbol.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    else {
      invalidArguments("A non-empty symbol is required.", result)
      return nil
    }

    let normalizedSymbol = symbol.trimmingCharacters(in: .whitespacesAndNewlines)
    let defaultHandle = UnsafeMutableRawPointer(bitPattern: -2)
    guard let functionAddress = dlsym(defaultHandle, normalizedSymbol) else {
      symbolNotFound(normalizedSymbol, result)
      return nil
    }
    return functionAddress
  }

  private static func handleDenySymbolHook(
    _ call: FlutterMethodCall,
    result: @escaping FlutterResult
  ) {
    guard
      let arguments = call.arguments as? [String: Any],
      let symbol = arguments["symbol"] as? String,
      !symbol.isEmpty
    else {
      invalidArguments("denySymbolHook expects a non-empty symbol.", result)
      return
    }

    #if arch(arm64)
    IOSSecuritySuite.denySymbolHook(symbol)
    result(nil)
    #else
    unsupported("denySymbolHook is available only on iOS arm64.", result)
    #endif
  }

  private static func handleMachOHash(
    _ call: FlutterMethodCall,
    result: @escaping FlutterResult
  ) {
    guard let arguments = call.arguments as? [String: Any] else {
      invalidArguments("getMachOFileHashValue expects a map argument.", result)
      return
    }

    #if arch(arm64)
    let target = imageTarget(arguments["imageName"])
    result(IOSSecuritySuite.getMachOFileHashValue(target))
    #else
    unsupported("getMachOFileHashValue is available only on iOS arm64.", result)
    #endif
  }

  private static func handleLoadedDylibs(
    _ call: FlutterMethodCall,
    result: @escaping FlutterResult
  ) {
    guard let arguments = call.arguments as? [String: Any] else {
      invalidArguments("findLoadedDylibs expects a map argument.", result)
      return
    }

    #if arch(arm64)
    let target = imageTarget(arguments["imageName"])
    result(IOSSecuritySuite.findLoadedDylibs(target))
    #else
    unsupported("findLoadedDylibs is available only on iOS arm64.", result)
    #endif
  }

  private static func handleWatchpoint(_ result: @escaping FlutterResult) {
    #if arch(arm64)
    result(IOSSecuritySuite.hasWatchpoint())
    #else
    unsupported("hasWatchpoint is available only on iOS arm64.", result)
    #endif
  }

  #if arch(arm64)
  private static func imageTarget(_ rawImageName: Any?) -> IntegrityCheckerImageTarget {
    guard
      let imageName = rawImageName as? String,
      !imageName.isEmpty
    else {
      return .default
    }
    return .custom(imageName)
  }
  #endif

  private static func handleDYLDInsertLibraries(
    _ result: @escaping FlutterResult
  ) {
    let configuredLibraries = dyldInsertLibraries()
    let loadedImages = loadedImageNames()
    let matchedLoadedImages = loadedImages.filter { imageName in
      configuredLibraries.contains { configured in
        image(imageName, matches: configured)
      }
    }
    let unexpectedLoadedImages = loadedImages.filter {
      !isTrustedImage($0)
    }
    let detected = !configuredLibraries.isEmpty
      || !matchedLoadedImages.isEmpty
      || !unexpectedLoadedImages.isEmpty

    result([
      "detected": detected,
      "configuredLibraries": configuredLibraries,
      "matchedLoadedImages": matchedLoadedImages,
      "unexpectedLoadedImages": unexpectedLoadedImages,
    ])
  }

  private static func dyldInsertLibraries() -> [String] {
    let rawValue: String?
    if let pointer = getenv("DYLD_INSERT_LIBRARIES") {
      rawValue = String(cString: pointer)
    } else {
      rawValue = ProcessInfo.processInfo.environment["DYLD_INSERT_LIBRARIES"]
    }

    guard let rawValue = rawValue else {
      return []
    }

    return rawValue
      .split(whereSeparator: { $0 == ":" })
      .map(String.init)
      .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
      .filter { !$0.isEmpty }
  }

  private static func loadedImageNames() -> [String] {
    var imageNames: [String] = []
    for index in 0..<_dyld_image_count() {
      guard let pointer = _dyld_get_image_name(index) else {
        continue
      }
      let imageName = String(cString: pointer)
      if !imageName.isEmpty {
        imageNames.append(imageName)
      }
    }
    return imageNames
  }

  private static func image(_ imageName: String, matches configured: String) -> Bool {
    let normalizedImage = imageName.lowercased()
    var normalizedConfigured = configured.lowercased()

    for prefix in ["@executable_path/", "@loader_path/", "@rpath/"] {
      if normalizedConfigured.hasPrefix(prefix) {
        normalizedConfigured = String(normalizedConfigured.dropFirst(prefix.count))
        break
      }
    }

    let configuredName = URL(fileURLWithPath: normalizedConfigured)
      .lastPathComponent
    let imageNameOnly = URL(fileURLWithPath: normalizedImage)
      .lastPathComponent

    return normalizedImage == normalizedConfigured
      || normalizedImage.hasSuffix("/" + normalizedConfigured)
      || (!configuredName.isEmpty && imageNameOnly == configuredName)
  }

  private static func isTrustedImage(_ imageName: String) -> Bool {
    let normalized = imageName.lowercased()
    let bundlePrefix = Bundle.main.bundlePath.lowercased() + "/"
    if normalized.hasPrefix(bundlePrefix) {
      return true
    }
    if let executablePath = Bundle.main.executablePath?.lowercased(),
      normalized == executablePath {
      return true
    }

    let trustedMarkers = [
      "/system/library/",
      "/usr/lib/",
      "/usr/lib/system/",
      "/library/developer/coresimulator/",
    ]
    return trustedMarkers.contains { normalized.contains($0) }
  }

  private static func isProxied(considerVPNConnectionAsProxy: Bool) -> Bool {
    if IOSSecuritySuite.amIProxied() {
      return true
    }
    guard considerVPNConnectionAsProxy else {
      return false
    }

    guard
      let unmanagedSettings = CFNetworkCopySystemProxySettings(),
      let settings = unmanagedSettings.takeRetainedValue() as? [String: Any],
      let scopedInterfaces = settings["__SCOPED__"] as? [String: Any]
    else {
      return false
    }

    let vpnInterfacePrefixes = ["tap", "tun", "ppp", "ipsec", "utun"]
    return scopedInterfaces.keys.contains { interface in
      vpnInterfacePrefixes.contains { interface.contains($0) }
    }
  }

  private static func failedCheckMap(
    _ failedCheck: FailedCheckType
  ) -> [String: Any] {
    [
      "check": String(describing: failedCheck.check),
      "failMessage": failedCheck.failMessage,
    ]
  }

  private static func fileIntegrityCheckMap(
    _ check: FileIntegrityCheck
  ) -> [String: Any] {
    switch check {
    case .bundleID(let expectedBundleId):
      return [
        "type": "bundleID",
        "expectedBundleId": expectedBundleId,
      ]
    case .mobileProvision(let expectedSha256):
      return [
        "type": "mobileProvision",
        "expectedSha256": expectedSha256,
      ]
    case .machO(let imageName, let expectedSha256):
      return [
        "type": "machO",
        "imageName": imageName,
        "expectedSha256": expectedSha256,
      ]
    }
  }

  private static func symbolNotFound(
    _ symbol: String,
    _ result: @escaping FlutterResult
  ) {
    result(
      FlutterError(
        code: "symbol_not_found",
        message: "Unable to resolve symbol: \(symbol)",
        details: nil
      )
    )
  }

  private static func invalidArguments(
    _ message: String,
    _ result: @escaping FlutterResult
  ) {
    result(FlutterError(code: "invalid_arguments", message: message, details: nil))
  }

  private static func unsupported(
    _ message: String,
    _ result: @escaping FlutterResult
  ) {
    result(FlutterError(code: "unsupported", message: message, details: nil))
  }
}
