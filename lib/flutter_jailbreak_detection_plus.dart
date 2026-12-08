import 'dart:async';

import 'package:flutter/services.dart';

/// Flutter 端设备安全检测 API。
///
/// Android 使用 RootBeer 检测 Root，iOS 使用
/// [IOSSecuritySuite](https://github.com/securing/IOSSecuritySuite) 检测越狱、
/// 调试器、模拟器、代理、注入和文件篡改等情况。
///
/// 基础用法：
/// ```dart
/// final jailbroken = await FlutterJailbreakDetectionPlus.amIJailbroken();
/// if (jailbroken) {
///   // 根据业务策略提示、降级或退出。
/// }
/// ```
///
/// 需要失败原因时，建议使用带 `FailedChecks` 的 API：
/// ```dart
/// final result =
///     await FlutterJailbreakDetectionPlus.amIJailbrokenWithFailedChecks();
/// debugPrint('jailbroken=${result.jailbroken}');
/// debugPrint('checks=${result.failedChecks}');
/// ```
///
/// 除 [jailbroken] 和 [developerMode] 外，标注为“仅 iOS”的能力在 Android
/// 上会抛出 [PlatformException]，错误码为 `unsupported`。
class FlutterJailbreakDetectionPlus {
  FlutterJailbreakDetectionPlus._();

  static const MethodChannel _channel = MethodChannel(
    'flutter_jailbreak_detection',
  );

  /// 当前设备是否已 Root（Android）或越狱（iOS）。
  ///
  /// 这是 [amIJailbroken] 的兼容旧版本 getter。平台未返回结果时会按“已越狱”
  /// 处理，即 fail closed。
  ///
  /// ```dart
  /// final compromised = await FlutterJailbreakDetectionPlus.jailbroken;
  /// if (compromised) {
  ///   showSecurityWarning();
  /// }
  /// ```
  static Future<bool> get jailbroken async {
    final value = await _channel.invokeMethod<bool>('jailbroken');
    return value ?? true;
  }

  /// 当前设备是否开启了开发者模式（Android）或正在模拟器中运行（iOS）。
  ///
  /// 为兼容旧版本保留。两个平台的语义并不相同，不要把该 getter 当成统一的
  /// “iOS 开发者模式”检测；需要明确检测模拟器时请使用 [amIRunInEmulator]。
  ///
  /// ```dart
  /// final developerMode =
  ///     await FlutterJailbreakDetectionPlus.developerMode;
  /// ```
  static Future<bool> get developerMode async {
    final value = await _channel.invokeMethod<bool>('developerMode');
    return value ?? true;
  }

  /// 检测当前设备是否已 Root（Android）或越狱（iOS）。
  ///
  /// 只需要布尔结果时使用本方法；需要定位具体风险指标时使用
  /// [amIJailbrokenWithFailedChecks]。
  ///
  /// ```dart
  /// final jailbroken = await FlutterJailbreakDetectionPlus.amIJailbroken();
  /// if (jailbroken) {
  ///   await blockSensitiveFeatures();
  /// }
  /// ```
  static Future<bool> amIJailbroken() {
    return _invokeRequiredBool('amIJailbroken');
  }

  /// 检测越狱状态，并返回 IOSSecuritySuite 发现的风险描述。
  ///
  /// [JailbreakCheckResult.failMessage] 是由英文风险指标拼接而成的诊断信息，
  /// 适合记录日志，不建议直接展示给最终用户。
  ///
  /// ```dart
  /// final result = await FlutterJailbreakDetectionPlus
  ///     .amIJailbrokenWithFailMessage();
  /// if (result.jailbroken) {
  ///   logger.warning('Jailbreak indicators: ${result.failMessage}');
  /// }
  /// ```
  ///
  /// 仅 iOS。
  static Future<JailbreakCheckResult> amIJailbrokenWithFailMessage() async {
    return _invokeCheckResult(
      'amIJailbrokenWithFailMessage',
      JailbreakCheckResult._fromChannelMap,
    );
  }

  /// 检测越狱状态，并返回结构化的失败检查项。
  ///
  /// 可以根据 [FailedCheckType.check] 区分“设备当前越狱”与“曾经越狱后恢复”，
  /// 例如同时命中可疑文件存在和可疑文件可写通常表示当前越狱环境。
  ///
  /// ```dart
  /// final result = await FlutterJailbreakDetectionPlus
  ///     .amIJailbrokenWithFailedChecks();
  /// final hasFileEvidence = result.failedChecks.any(
  ///   (item) =>
  ///       item.check == FailedCheck.existenceOfSuspiciousFiles ||
  ///       item.check == FailedCheck.suspiciousFilesCanBeOpened,
  /// );
  /// ```
  ///
  /// 仅 iOS。
  static Future<JailbreakCheckResult> amIJailbrokenWithFailedChecks() async {
    return _invokeCheckResult(
      'amIJailbrokenWithFailedChecks',
      JailbreakCheckResult._fromChannelMap,
    );
  }

  /// 检测 App 是否运行在 iOS 模拟器中。
  ///
  /// ```dart
  /// final simulator =
  ///     await FlutterJailbreakDetectionPlus.amIRunInEmulator();
  /// ```
  ///
  /// 仅 iOS。
  static Future<bool> amIRunInEmulator() {
    return _invokeRequiredBool('amIRunInEmulator');
  }

  /// 检测 `DYLD_INSERT_LIBRARIES` 注入和可疑已加载动态库。
  ///
  /// 该方法读取当前进程的 `DYLD_INSERT_LIBRARIES` 环境变量，并将其中的路径
  /// 与 `_dyld_image_count()` 扫描到的已加载镜像进行匹配。同时会标记位于
  /// 系统目录和当前 App Bundle 之外的动态库。
  ///
  /// 返回值包括：
  /// - [DYLDInsertLibrariesCheckResult.configuredLibraries]：环境变量中的条目；
  /// - [DYLDInsertLibrariesCheckResult.matchedLoadedImages]：已经加载且与环境
  ///   变量条目匹配的镜像；
  /// - [DYLDInsertLibrariesCheckResult.unexpectedLoadedImages]：不位于可信系统
  ///   路径或 App Bundle 内的镜像。
  ///
  /// ```dart
  /// final result = await FlutterJailbreakDetectionPlus
  ///     .detectDYLDInsertLibraries();
  /// if (result.detected) {
  ///   logger.warning('DYLD injection: ${result.configuredLibraries}');
  ///   logger.warning('Unexpected images: ${result.unexpectedLoadedImages}');
  ///   await blockSensitiveFlow();
  /// }
  /// ```
  ///
  /// iOS 可能限制或清理该环境变量，因此 `detected == false` 不代表绝对没有
  /// 注入。建议在启动早期调用，并与 [amIJailbrokenWithFailedChecks] 和
  /// [amIReverseEngineeredWithFailedChecks] 组合使用。
  ///
  /// 仅 iOS。
  static Future<DYLDInsertLibrariesCheckResult>
      detectDYLDInsertLibraries() async {
    final raw = await _channel.invokeMapMethod<String, Object?>(
      'detectDYLDInsertLibraries',
    );
    if (raw == null) {
      throw _invalidResponse('detectDYLDInsertLibraries');
    }
    return DYLDInsertLibrariesCheckResult._fromChannelMap(raw);
  }

  /// 检测当前 App 是否正在被调试器附加。
  ///
  /// ```dart
  /// final debugged = await FlutterJailbreakDetectionPlus.amIDebugged();
  /// if (debugged) {
  ///   logger.warning('A debugger is attached.');
  /// }
  /// ```
  ///
  /// 仅 iOS。
  static Future<bool> amIDebugged() {
    return _invokeRequiredBool('amIDebugged');
  }

  /// 拒绝调试器附加，提高 App 的抗调试能力。
  ///
  /// 建议在启动早期调用，并与 [amIDebugged] 的检测结果配合使用。该方法只
  /// 设置进程防护策略，不会终止当前 App。
  ///
  /// ```dart
  /// await FlutterJailbreakDetectionPlus.denyDebugger();
  /// ```
  ///
  /// 仅 iOS。
  static Future<void> denyDebugger() async {
    await _channel.invokeMethod<void>('denyDebugger');
  }

  /// 检测 App 是否由非 launchd 的父进程启动。
  ///
  /// 返回 `true` 表示启动父进程不是 `launchd`（PID 1），可能由调试器或脚本
  /// 拉起。
  ///
  /// ```dart
  /// final unexpectedParent =
  ///     await FlutterJailbreakDetectionPlus.isParentPidUnexpected();
  /// ```
  ///
  /// 仅 iOS。
  static Future<bool> isParentPidUnexpected() {
    return _invokeRequiredBool('isParentPidUnexpected');
  }

  /// 根据指定的完整性检查项检测 App 是否被篡改。
  ///
  /// 支持 Bundle ID、`embedded.mobileprovision` SHA-256、动态库
  /// `__TEXT.__text` SHA-256 三种检查。Mach-O 检查仅在 arm64 动态库中有效。
  ///
  /// ```dart
  /// final result = await FlutterJailbreakDetectionPlus.amITampered([
  ///   const FileIntegrityCheck.bundleID('com.example.app'),
  ///   const FileIntegrityCheck.mobileProvision('<sha256>'),
  ///   const FileIntegrityCheck.machO('MyDylib', '<sha256>'),
  /// ]);
  /// if (result.tampered) {
  ///   logger.warning('Hit checks: ${result.hitChecks}');
  /// }
  /// ```
  ///
  /// 仅 iOS。
  static Future<FileIntegrityCheckResult> amITampered(
    List<FileIntegrityCheck> checks,
  ) async {
    final raw = await _channel.invokeMapMethod<String, Object?>(
      'amITampered',
      <String, Object?>{
        'checks': checks.map((check) => check._toChannelMap()).toList(),
      },
    );
    if (raw == null) {
      throw _invalidResponse('amITampered');
    }
    return FileIntegrityCheckResult._fromChannelMap(raw);
  }

  /// 检测设备上是否存在常见逆向工程工具。
  ///
  /// ```dart
  /// final reverseEngineered =
  ///     await FlutterJailbreakDetectionPlus.amIReverseEngineered();
  /// ```
  ///
  /// 仅 iOS。
  static Future<bool> amIReverseEngineered() {
    return _invokeRequiredBool('amIReverseEngineered');
  }

  /// 检测常见逆向工程工具，并返回结构化失败检查项。
  ///
  /// ```dart
  /// final result = await FlutterJailbreakDetectionPlus
  ///     .amIReverseEngineeredWithFailedChecks();
  /// for (final failed in result.failedChecks) {
  ///   logger.warning('${failed.check.name}: ${failed.failMessage}');
  /// }
  /// ```
  ///
  /// 仅 iOS。
  static Future<ReverseEngineeringCheckResult>
      amIReverseEngineeredWithFailedChecks() async {
    return _invokeCheckResult(
      'amIReverseEngineeredWithFailedChecks',
      ReverseEngineeringCheckResult._fromChannelMap,
    );
  }

  /// 检测指定 Objective-C 方法是否被运行时 Hook。
  ///
  /// [detectionClass] 应传 Objective-C 可见的类名，例如 `SomeClass`；
  /// [selectorName] 传方法选择器名，例如 `someFunction` 或
  /// `someFunctionWithArgument:`。纯 Swift 类型需使用 `@objc` 暴露后再检测。
  /// [dyldAllowList] 中的动态库被视为可信来源。
  ///
  /// ```dart
  /// final hooked = await FlutterJailbreakDetectionPlus.amIRuntimeHooked(
  ///   dyldAllowList: const ['IOSSecuritySuite', 'MyApp'],
  ///   detectionClass: 'SecurityProbe',
  ///   selectorName: 'validateToken:',
  ///   isClassMethod: false,
  /// );
  /// ```
  ///
  /// 实验性能力，仅 iOS。
  static Future<bool> amIRuntimeHooked({
    required List<String> dyldAllowList,
    required String detectionClass,
    required String selectorName,
    bool isClassMethod = false,
  }) {
    return _invokeRequiredBool('amIRuntimeHooked', <String, Object?>{
      'dyldAllowList': dyldAllowList,
      'detectionClass': detectionClass,
      'selector': selectorName,
      'isClassMethod': isClassMethod,
    });
  }

  /// 检测系统 HTTP 代理，可选择同时把 VPN 连接视为代理。
  ///
  /// ```dart
  /// final proxied = await FlutterJailbreakDetectionPlus.amIProxied(
  ///   considerVPNConnectionAsProxy: true,
  /// );
  /// ```
  ///
  /// 仅 iOS。
  static Future<bool> amIProxied({bool considerVPNConnectionAsProxy = false}) {
    return _invokeRequiredBool('amIProxied', <String, Object?>{
      'considerVPNConnectionAsProxy': considerVPNConnectionAsProxy,
    });
  }

  /// 检测设备是否开启了 iOS 锁定模式（Lockdown Mode）。
  ///
  /// ```dart
  /// final lockdown =
  ///     await FlutterJailbreakDetectionPlus.amIInLockdownMode();
  /// ```
  ///
  /// 仅 iOS 16 及以上；低版本系统会返回 `unsupported`。
  static Future<bool> amIInLockdownMode() {
    return _invokeRequiredBool('amIInLockdownMode');
  }

  /// 修复指定符号被 fishhook Hook 的绑定。
  ///
  /// Swift 符号需传 mangled name，例如 `abort` 可直接传符号名。该能力用于
  /// 启动早期的抗 Hook 加固，调用后不会返回“是否修复成功”。
  ///
  /// ```dart
  /// await FlutterJailbreakDetectionPlus.denySymbolHook('abort');
  /// ```
  ///
  /// 实验性能力，仅 iOS arm64。
  static Future<void> denySymbolHook(String symbol) async {
    if (symbol.isEmpty) {
      throw ArgumentError.value(symbol, 'symbol', 'must not be empty');
    }
    await _channel.invokeMethod<void>('denySymbolHook', <String, Object?>{
      'symbol': symbol,
    });
  }

  /// 检测指定原生符号对应的函数是否被 MSHook。
  ///
  /// [symbol] 是可在当前进程解析的 C 符号名或 Swift mangled name，例如
  /// `dlsym` 或 `$s10Foundation5NSLogyySS_s7CVarArg_pdtF`。函数地址由 iOS
  /// 原生端通过 `dlsym` 解析，Dart 不接触原生地址。
  ///
  /// ```dart
  /// final hooked =
  ///     await FlutterJailbreakDetectionPlus.amIMSHookedBySymbol('dlsym');
  /// ```
  ///
  /// 仅 iOS arm64；无法解析的符号会抛出 `PlatformException`。
  static Future<bool> amIMSHookedBySymbol(String symbol) async {
    return _invokeRequiredBool(
      'amIMSHookedBySymbol',
      _symbolArguments(symbol),
    );
  }

  /// 恢复指定符号被 MSHook 前的函数绑定。
  ///
  /// [symbol] 必须是可通过 `dlsym` 解析的原生符号名。返回 `true` 表示
  /// IOSSecuritySuite 找到并恢复了原函数绑定；返回 `false` 表示没有发现可
  /// 恢复的 MSHook。
  ///
  /// ```dart
  /// final restored =
  ///     await FlutterJailbreakDetectionPlus.denyMSHookBySymbol('dlsym');
  /// ```
  ///
  /// 仅 iOS arm64。
  static Future<bool> denyMSHookBySymbol(String symbol) async {
    return _invokeRequiredBool(
      'denyMSHookBySymbol',
      _symbolArguments(symbol),
    );
  }

  /// 检测指定符号对应函数是否存在断点。
  ///
  /// [functionSize] 可指定扫描的函数字节数；不传时由 IOSSecuritySuite 按
  /// 当前内存区域扫描。[symbol] 必须是可由 `dlsym` 解析的原生符号名。
  ///
  /// ```dart
  /// final breakpoint =
  ///     await FlutterJailbreakDetectionPlus.hasBreakpointAtSymbol(
  ///   'dlsym',
  ///   functionSize: 64,
  /// );
  /// ```
  ///
  /// 仅 iOS arm64。
  static Future<bool> hasBreakpointAtSymbol(
    String symbol, {
    int? functionSize,
  }) async {
    if (functionSize != null && functionSize < 0) {
      throw ArgumentError.value(
        functionSize,
        'functionSize',
        'must be greater than or equal to 0',
      );
    }
    final arguments = <String, Object?>{
      ..._symbolArguments(symbol),
      if (functionSize != null) 'functionSize': functionSize,
    };
    return _invokeRequiredBool('hasBreakpointAtSymbol', arguments);
  }

  /// 获取指定镜像 Mach-O `__TEXT.__text` 的 SHA-256。
  ///
  /// [imageName] 为空时检查当前默认镜像；否则传已加载动态库的名称。该能力
  /// 仅适用于 arm64 动态库，失败时返回 `null`。
  ///
  /// ```dart
  /// final hash = await FlutterJailbreakDetectionPlus.getMachOFileHashValue(
  ///   imageName: 'MyDylib',
  /// );
  /// final expected = '6d8d460b...';
  /// if (hash == null || hash != expected) {
  ///   logger.warning('Mach-O integrity check failed.');
  /// }
  /// ```
  ///
  /// 仅 iOS arm64。
  static Future<String?> getMachOFileHashValue({String? imageName}) async {
    return _channel.invokeMethod<String>(
      'getMachOFileHashValue',
      <String, Object?>{'imageName': imageName},
    );
  }

  /// 列出指定 Mach-O 镜像在 load commands 中声明的动态库依赖名称。
  ///
  /// 该方法解析 `LC_LOAD_DYLIB` / `LC_LOAD_WEAK_DYLIB`，不会读取
  /// `DYLD_INSERT_LIBRARIES`，也不保证返回所有当前已加载镜像。
  /// [imageName] 为空时检查当前默认镜像。该能力仅适用于 arm64 动态库，
  /// 失败时返回 `null`。
  ///
  /// ```dart
  /// final dylibs =
  ///     await FlutterJailbreakDetectionPlus.findLoadedDylibs();
  /// final suspicious = dylibs?.where(
  ///   (name) => name.contains('Frida'),
  /// );
  /// ```
  ///
  /// 仅 iOS arm64。
  static Future<List<String>?> findLoadedDylibs({String? imageName}) async {
    final values = await _channel.invokeListMethod<String>(
      'findLoadedDylibs',
      <String, Object?>{'imageName': imageName},
    );
    return values;
  }

  /// 检测当前进程是否设置了硬件 watchpoint。
  ///
  /// ```dart
  /// final watched = await FlutterJailbreakDetectionPlus.hasWatchpoint();
  /// ```
  ///
  /// 仅 iOS arm64。
  static Future<bool> hasWatchpoint() {
    return _invokeRequiredBool('hasWatchpoint');
  }

  static Map<String, Object?> _symbolArguments(String symbol) {
    final normalizedSymbol = symbol.trim();
    if (normalizedSymbol.isEmpty) {
      throw ArgumentError.value(symbol, 'symbol', 'must not be empty');
    }
    return <String, Object?>{'symbol': normalizedSymbol};
  }

  static Future<bool> _invokeRequiredBool(
    String method, [
    Map<String, Object?>? arguments,
  ]) async {
    final value = await _channel.invokeMethod<bool>(method, arguments);
    if (value == null) {
      throw _invalidResponse(method);
    }
    return value;
  }

  static Future<T> _invokeCheckResult<T>(
    String method,
    T Function(Map<String, Object?> raw) parse,
  ) async {
    final raw = await _channel.invokeMapMethod<String, Object?>(method);
    if (raw == null) {
      throw _invalidResponse(method);
    }
    return parse(raw);
  }

  static PlatformException _invalidResponse(String method) {
    return PlatformException(
      code: 'invalid_response',
      message: 'Method "$method" returned no value.',
    );
  }
}

/// `DYLD_INSERT_LIBRARIES` 注入检测结果。
class DYLDInsertLibrariesCheckResult {
  /// 创建动态库注入检测结果。
  const DYLDInsertLibrariesCheckResult({
    required this.detected,
    required this.configuredLibraries,
    required this.matchedLoadedImages,
    required this.unexpectedLoadedImages,
  });

  /// 是否发现环境变量条目、匹配到的已加载镜像或不可信动态库。
  final bool detected;

  /// `DYLD_INSERT_LIBRARIES` 中解析出的动态库路径或名称。
  final List<String> configuredLibraries;

  /// 已加载且与环境变量条目匹配的镜像路径。
  final List<String> matchedLoadedImages;

  /// 不在系统可信路径或当前 App Bundle 中的已加载镜像路径。
  final List<String> unexpectedLoadedImages;

  /// 从 MethodChannel Map 解析动态库注入检测结果。
  factory DYLDInsertLibrariesCheckResult._fromChannelMap(
    Map<String, Object?> raw,
  ) {
    return DYLDInsertLibrariesCheckResult(
      detected: _requiredBool(raw, 'detected'),
      configuredLibraries: _stringList(raw['configuredLibraries']),
      matchedLoadedImages: _stringList(raw['matchedLoadedImages']),
      unexpectedLoadedImages: _stringList(raw['unexpectedLoadedImages']),
    );
  }

  @override
  String toString() => 'DYLDInsertLibrariesCheckResult(detected: $detected, '
      'configuredLibraries: $configuredLibraries, '
      'matchedLoadedImages: $matchedLoadedImages, '
      'unexpectedLoadedImages: $unexpectedLoadedImages)';
}

/// IOSSecuritySuite 执行过的安全检查类型。
///
/// 详细越狱检测的失败项会携带这里的检查类型。
enum FailedCheck {
  /// 检测到可疑的越狱应用 URL Scheme。
  urlSchemes,

  /// 检测到常见越狱文件。
  existenceOfSuspiciousFiles,

  /// 可疑越狱文件可以被打开。
  suspiciousFilesCanBeOpened,

  /// 受限系统目录可以写入。
  restrictedDirectoriesWriteable,

  /// App 可以创建子进程。
  fork,

  /// 受限目录存在可疑符号链接。
  symbolicLinks,

  /// 动态加载器包含可疑条目。
  dyld,

  /// 本机开放了常见越狱服务端口。
  openedPorts,

  /// `pselect` 返回值存在越狱环境特征。
  pSelectFlag,

  /// 检测到常见越狱工具的 Objective-C 类。
  suspiciousObjCClasses;

  /// 从原生枚举名解析检查类型。
  static FailedCheck _fromChannelValue(String value) {
    return FailedCheck.values.firstWhere(
      (check) => check.name == value,
      orElse: () => throw FormatException('Unknown FailedCheck: $value'),
    );
  }
}

/// 单项安全检查的失败原因。
class FailedCheckType {
  /// 创建一个结构化失败检查项。
  const FailedCheckType({required this.check, required this.failMessage});

  /// 失败的安全检查类型。
  final FailedCheck check;

  /// IOSSecuritySuite 返回的英文诊断信息。
  final String failMessage;

  /// 从 MethodChannel Map 解析失败检查项。
  factory FailedCheckType._fromChannelMap(Map<String, Object?> raw) {
    final check = raw['check'];
    final failMessage = raw['failMessage'];
    if (check is! String || failMessage is! String) {
      throw const FormatException('Invalid FailedCheckType payload.');
    }
    return FailedCheckType(
      check: FailedCheck._fromChannelValue(check),
      failMessage: failMessage,
    );
  }

  @override
  String toString() => 'FailedCheckType(${check.name}: $failMessage)';
}

/// 越狱检测结果。
class JailbreakCheckResult {
  /// 创建越狱检测结果。
  const JailbreakCheckResult({
    required this.jailbroken,
    required this.failMessage,
    required this.failedChecks,
  });

  /// 当前设备是否越狱。
  final bool jailbroken;

  /// 所有失败检查拼接出的诊断信息；未越狱时为空字符串。
  final String failMessage;

  /// 结构化失败检查项；简单消息模式下可能为空。
  final List<FailedCheckType> failedChecks;

  /// 从 MethodChannel Map 解析越狱检测结果。
  factory JailbreakCheckResult._fromChannelMap(Map<String, Object?> raw) {
    return JailbreakCheckResult(
      jailbroken: _requiredBool(raw, 'jailbroken'),
      failMessage: _optionalString(raw, 'failMessage'),
      failedChecks: _failedChecks(raw['failedChecks']),
    );
  }

  @override
  String toString() =>
      'JailbreakCheckResult(jailbroken: $jailbroken, failMessage: '
      '$failMessage, failedChecks: $failedChecks)';
}

/// 逆向工程环境检测结果。
class ReverseEngineeringCheckResult {
  /// 创建逆向工程环境检测结果。
  const ReverseEngineeringCheckResult({
    required this.reverseEngineered,
    required this.failMessage,
    required this.failedChecks,
  });

  /// 是否发现逆向工程证据。
  final bool reverseEngineered;

  /// 所有失败检查拼接出的诊断信息。
  final String failMessage;

  /// 结构化失败检查项。
  final List<FailedCheckType> failedChecks;

  /// 从 MethodChannel Map 解析逆向工程检测结果。
  factory ReverseEngineeringCheckResult._fromChannelMap(
    Map<String, Object?> raw,
  ) {
    return ReverseEngineeringCheckResult(
      reverseEngineered: _requiredBool(raw, 'reverseEngineered'),
      failMessage: _optionalString(raw, 'failMessage'),
      failedChecks: _failedChecks(raw['failedChecks']),
    );
  }

  @override
  String toString() => 'ReverseEngineeringCheckResult(reverseEngineered: '
      '$reverseEngineered, failMessage: $failMessage, '
      'failedChecks: $failedChecks)';
}

/// App 文件完整性检查项。
///
/// 使用命名构造器创建检查项：
/// ```dart
/// const checks = [
///   FileIntegrityCheck.bundleID('com.example.app'),
///   FileIntegrityCheck.mobileProvision('<sha256>'),
///   FileIntegrityCheck.machO('MyDylib', '<sha256>'),
/// ];
/// ```
sealed class FileIntegrityCheck {
  const FileIntegrityCheck();

  /// 检查当前 Bundle ID 是否与 [expectedBundleId] 一致。
  const factory FileIntegrityCheck.bundleID(String expectedBundleId) =
      BundleIDIntegrityCheck;

  /// 检查 `embedded.mobileprovision` 的 SHA-256。
  const factory FileIntegrityCheck.mobileProvision(String expectedSha256) =
      MobileProvisionIntegrityCheck;

  /// 检查指定动态库 `__TEXT.__text` 的 SHA-256。
  const factory FileIntegrityCheck.machO(
    String imageName,
    String expectedSha256,
  ) = MachOIntegrityCheck;

  /// 转换为 MethodChannel 参数。
  Map<String, Object?> _toChannelMap();
}

/// Bundle ID 完整性检查项。
class BundleIDIntegrityCheck extends FileIntegrityCheck {
  /// 创建 Bundle ID 完整性检查项。
  const BundleIDIntegrityCheck(this.expectedBundleId);

  /// 期望的 Bundle ID。
  final String expectedBundleId;

  @override
  Map<String, Object?> _toChannelMap() {
    return <String, Object?>{
      'type': 'bundleID',
      'expectedBundleId': expectedBundleId,
    };
  }

  @override
  String toString() => 'BundleIDIntegrityCheck($expectedBundleId)';
}

/// `embedded.mobileprovision` 完整性检查项。
class MobileProvisionIntegrityCheck extends FileIntegrityCheck {
  /// 创建 mobileprovision 完整性检查项。
  const MobileProvisionIntegrityCheck(this.expectedSha256);

  /// 期望的 SHA-256 十六进制字符串。
  final String expectedSha256;

  @override
  Map<String, Object?> _toChannelMap() {
    return <String, Object?>{
      'type': 'mobileProvision',
      'expectedSha256': expectedSha256,
    };
  }

  @override
  String toString() => 'MobileProvisionIntegrityCheck($expectedSha256)';
}

/// 动态库 Mach-O 完整性检查项。
class MachOIntegrityCheck extends FileIntegrityCheck {
  /// 创建动态库 Mach-O 完整性检查项。
  const MachOIntegrityCheck(this.imageName, this.expectedSha256);

  /// 已加载动态库名称。
  final String imageName;

  /// 期望的 `__TEXT.__text` SHA-256。
  final String expectedSha256;

  @override
  Map<String, Object?> _toChannelMap() {
    return <String, Object?>{
      'type': 'machO',
      'imageName': imageName,
      'expectedSha256': expectedSha256,
    };
  }

  @override
  String toString() => 'MachOIntegrityCheck($imageName, $expectedSha256)';
}

/// App 文件完整性检查结果。
class FileIntegrityCheckResult {
  /// 创建文件完整性检查结果。
  const FileIntegrityCheckResult({
    required this.tampered,
    required this.hitChecks,
  });

  /// 是否至少命中一个篡改检查项。
  final bool tampered;

  /// 命中的检查项，保留用户传入的期望值。
  final List<FileIntegrityCheck> hitChecks;

  /// 从 MethodChannel Map 解析文件完整性结果。
  factory FileIntegrityCheckResult._fromChannelMap(Map<String, Object?> raw) {
    final checks = raw['hitChecks'];
    return FileIntegrityCheckResult(
      tampered: _requiredBool(raw, 'tampered'),
      hitChecks: [
        if (checks is List)
          for (final check in checks)
            if (check is Map) _integrityCheckFromChannelMap(_stringMap(check)),
      ],
    );
  }

  @override
  String toString() =>
      'FileIntegrityCheckResult(tampered: $tampered, hitChecks: $hitChecks)';
}

FileIntegrityCheck _integrityCheckFromChannelMap(Map<String, Object?> raw) {
  switch (raw['type']) {
    case 'bundleID':
      return FileIntegrityCheck.bundleID(
        _requiredString(raw, 'expectedBundleId'),
      );
    case 'mobileProvision':
      return FileIntegrityCheck.mobileProvision(
        _requiredString(raw, 'expectedSha256'),
      );
    case 'machO':
      return FileIntegrityCheck.machO(
        _requiredString(raw, 'imageName'),
        _requiredString(raw, 'expectedSha256'),
      );
    default:
      throw FormatException('Unknown FileIntegrityCheck payload: $raw');
  }
}

List<String> _stringList(Object? value) {
  if (value is! List) return const [];
  return [
    for (final item in value)
      if (item is String) item,
  ];
}

List<FailedCheckType> _failedChecks(Object? value) {
  if (value is! List) return const [];
  return [
    for (final item in value)
      if (item is Map) FailedCheckType._fromChannelMap(_stringMap(item)),
  ];
}

Map<String, Object?> _stringMap(Map<Object?, Object?> raw) {
  return <String, Object?>{
    for (final entry in raw.entries)
      if (entry.key is String) entry.key! as String: entry.value,
  };
}

bool _requiredBool(Map<String, Object?> raw, String key) {
  final value = raw[key];
  if (value is bool) return value;
  throw FormatException('Expected bool at "$key", got $value.');
}

String _requiredString(Map<String, Object?> raw, String key) {
  final value = raw[key];
  if (value is String) return value;
  throw FormatException('Expected String at "$key", got $value.');
}

String _optionalString(Map<String, Object?> raw, String key) {
  final value = raw[key];
  return value is String ? value : '';
}
