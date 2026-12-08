import 'package:flutter/services.dart';
import 'package:flutter_jailbreak_detection_plus/flutter_jailbreak_detection_plus.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const channel = MethodChannel('flutter_jailbreak_detection');
  final calls = <MethodCall>[];
  Object? Function(MethodCall call)? handler;

  setUp(() {
    calls.clear();
    handler = null;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      return handler?.call(call);
    });
  });

  tearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, null);
  });

  test('legacy getters fail closed when the platform returns null', () async {
    handler = (_) => null;

    expect(await FlutterJailbreakDetectionPlus.jailbroken, isTrue);
    expect(await FlutterJailbreakDetectionPlus.developerMode, isTrue);
  });

  test('amIJailbroken forwards a non-null platform value', () async {
    handler = (_) => true;

    expect(await FlutterJailbreakDetectionPlus.amIJailbroken(), isTrue);
    expect(calls.single.method, 'amIJailbroken');
  });

  test('jailbreak message result is parsed', () async {
    handler = (_) => <String, Object?>{
          'jailbroken': true,
          'failMessage': 'Suspicious file exists',
          'failedChecks': <Object?>[],
        };

    final result =
        await FlutterJailbreakDetectionPlus.amIJailbrokenWithFailMessage();

    expect(result.jailbroken, isTrue);
    expect(result.failMessage, 'Suspicious file exists');
    expect(result.failedChecks, isEmpty);
  });

  test('failed checks are parsed into typed values', () async {
    handler = (_) => <String, Object?>{
          'reverseEngineered': true,
          'failMessage': 'Frida detected',
          'failedChecks': <Object?>[
            <String, Object?>{
              'check': 'dyld',
              'failMessage': 'Frida detected',
            },
          ],
        };

    final result = await FlutterJailbreakDetectionPlus
        .amIReverseEngineeredWithFailedChecks();

    expect(result.reverseEngineered, isTrue);
    expect(result.failedChecks.single.check, FailedCheck.dyld);
    expect(result.failedChecks.single.failMessage, 'Frida detected');
  });

  test('detectDYLDInsertLibraries returns structured injection evidence',
      () async {
    handler = (_) => <String, Object?>{
          'detected': true,
          'configuredLibraries': <String>['@rpath/Injected.dylib'],
          'matchedLoadedImages': <String>['/tmp/Injected.dylib'],
          'unexpectedLoadedImages': <String>['/tmp/Injected.dylib'],
        };

    final result =
        await FlutterJailbreakDetectionPlus.detectDYLDInsertLibraries();

    expect(result.detected, isTrue);
    expect(result.configuredLibraries, <String>['@rpath/Injected.dylib']);
    expect(result.matchedLoadedImages, <String>['/tmp/Injected.dylib']);
    expect(result.unexpectedLoadedImages, <String>['/tmp/Injected.dylib']);
    expect(calls.single.method, 'detectDYLDInsertLibraries');
    expect(calls.single.arguments, isNull);
  });

  test('all simple security methods forward their channel methods', () async {
    final responses = <String, Object?>{
      'amIJailbroken': false,
      'amIJailbrokenWithFailedChecks': <String, Object?>{
        'jailbroken': true,
        'failMessage': 'Suspicious file exists',
        'failedChecks': <Object?>[
          <String, Object?>{
            'check': 'existenceOfSuspiciousFiles',
            'failMessage': 'Suspicious file exists',
          },
        ],
      },
      'amIRunInEmulator': true,
      'amIDebugged': true,
      'denyDebugger': null,
      'isParentPidUnexpected': true,
      'amIReverseEngineered': true,
      'amIProxied': true,
      'amIInLockdownMode': true,
      'denySymbolHook': null,
      'hasWatchpoint': true,
    };
    handler = (call) => responses[call.method];

    expect(await FlutterJailbreakDetectionPlus.amIJailbroken(), isFalse);

    final jailbreak =
        await FlutterJailbreakDetectionPlus.amIJailbrokenWithFailedChecks();
    expect(jailbreak.jailbroken, isTrue);
    expect(jailbreak.failedChecks.single.check,
        FailedCheck.existenceOfSuspiciousFiles);

    expect(await FlutterJailbreakDetectionPlus.amIRunInEmulator(), isTrue);
    expect(await FlutterJailbreakDetectionPlus.amIDebugged(), isTrue);
    await FlutterJailbreakDetectionPlus.denyDebugger();
    expect(
      await FlutterJailbreakDetectionPlus.isParentPidUnexpected(),
      isTrue,
    );
    expect(
      await FlutterJailbreakDetectionPlus.amIReverseEngineered(),
      isTrue,
    );
    expect(
      await FlutterJailbreakDetectionPlus.amIProxied(
        considerVPNConnectionAsProxy: true,
      ),
      isTrue,
    );
    expect(await FlutterJailbreakDetectionPlus.amIInLockdownMode(), isTrue);
    await FlutterJailbreakDetectionPlus.denySymbolHook('abort');
    expect(await FlutterJailbreakDetectionPlus.hasWatchpoint(), isTrue);

    expect(
      calls.map((call) => call.method).toList(),
      <String>[
        'amIJailbroken',
        'amIJailbrokenWithFailedChecks',
        'amIRunInEmulator',
        'amIDebugged',
        'denyDebugger',
        'isParentPidUnexpected',
        'amIReverseEngineered',
        'amIProxied',
        'amIInLockdownMode',
        'denySymbolHook',
        'hasWatchpoint',
      ],
    );
    expect(
      calls.firstWhere((call) => call.method == 'amIProxied').arguments,
      <String, Object?>{'considerVPNConnectionAsProxy': true},
    );
    expect(
      calls.firstWhere((call) => call.method == 'denySymbolHook').arguments,
      <String, Object?>{'symbol': 'abort'},
    );
  });

  test('integrity checks serialize and hit checks parse back', () async {
    handler = (call) {
      expect(call.arguments, <String, Object?>{
        'checks': <Object?>[
          <String, Object?>{
            'type': 'bundleID',
            'expectedBundleId': 'com.example.app',
          },
          <String, Object?>{
            'type': 'mobileProvision',
            'expectedSha256': 'provision-hash',
          },
          <String, Object?>{
            'type': 'machO',
            'imageName': 'MyDylib',
            'expectedSha256': 'macho-hash',
          },
        ],
      });
      return <String, Object?>{
        'tampered': true,
        'hitChecks': <Object?>[
          <String, Object?>{
            'type': 'machO',
            'imageName': 'MyDylib',
            'expectedSha256': 'macho-hash',
          },
        ],
      };
    };

    final result = await FlutterJailbreakDetectionPlus.amITampered([
      const FileIntegrityCheck.bundleID('com.example.app'),
      const FileIntegrityCheck.mobileProvision('provision-hash'),
      const FileIntegrityCheck.machO('MyDylib', 'macho-hash'),
    ]);

    expect(result.tampered, isTrue);
    expect(result.hitChecks.single, isA<MachOIntegrityCheck>());
    final hit = result.hitChecks.single as MachOIntegrityCheck;
    expect(hit.imageName, 'MyDylib');
    expect(hit.expectedSha256, 'macho-hash');
    expect(calls.single.method, 'amITampered');
  });

  test('runtime hook parameters are forwarded', () async {
    handler = (_) => false;

    final result = await FlutterJailbreakDetectionPlus.amIRuntimeHooked(
      dyldAllowList: const ['IOSSecuritySuite'],
      detectionClass: 'SecurityProbe',
      selectorName: 'validateToken:',
      isClassMethod: true,
    );

    expect(result, isFalse);
    expect(calls.single.arguments, <String, Object?>{
      'dyldAllowList': <String>['IOSSecuritySuite'],
      'detectionClass': 'SecurityProbe',
      'selector': 'validateToken:',
      'isClassMethod': true,
    });
  });

  test('Mach-O helpers forward optional image names', () async {
    handler = (call) {
      return switch (call.method) {
        'getMachOFileHashValue' => 'abc123',
        'findLoadedDylibs' => <String>['Foundation', 'MyDylib'],
        _ => throw StateError('Unexpected method ${call.method}'),
      };
    };

    expect(
      await FlutterJailbreakDetectionPlus.getMachOFileHashValue(
        imageName: 'MyDylib',
      ),
      'abc123',
    );
    expect(
      await FlutterJailbreakDetectionPlus.findLoadedDylibs(
        imageName: 'MyDylib',
      ),
      <String>['Foundation', 'MyDylib'],
    );
    expect(calls[0].arguments, <String, Object?>{'imageName': 'MyDylib'});
    expect(calls[1].arguments, <String, Object?>{'imageName': 'MyDylib'});
  });

  test('required boolean methods reject null responses', () async {
    handler = (_) => null;

    expect(
      () => FlutterJailbreakDetectionPlus.amIDebugged(),
      throwsA(
        isA<PlatformException>().having(
          (error) => error.code,
          'code',
          'invalid_response',
        ),
      ),
    );
  });

  test('MSHook symbol APIs forward native symbol names', () async {
    handler = (call) {
      return switch (call.method) {
        'amIMSHookedBySymbol' => true,
        'denyMSHookBySymbol' => true,
        'hasBreakpointAtSymbol' => false,
        _ => throw StateError('Unexpected method ${call.method}'),
      };
    };

    expect(
      await FlutterJailbreakDetectionPlus.amIMSHookedBySymbol(' dlsym '),
      isTrue,
    );
    expect(
      await FlutterJailbreakDetectionPlus.denyMSHookBySymbol('read'),
      isTrue,
    );
    expect(
      await FlutterJailbreakDetectionPlus.hasBreakpointAtSymbol(
        'write',
        functionSize: 64,
      ),
      isFalse,
    );

    expect(calls.map((call) => call.arguments), <Object?>[
      <String, Object?>{'symbol': 'dlsym'},
      <String, Object?>{'symbol': 'read'},
      <String, Object?>{'symbol': 'write', 'functionSize': 64},
    ]);
  });

  test('MSHook symbol APIs reject empty symbols and invalid sizes', () async {
    await expectLater(
      FlutterJailbreakDetectionPlus.amIMSHookedBySymbol('  '),
      throwsArgumentError,
    );
    await expectLater(
      FlutterJailbreakDetectionPlus.denyMSHookBySymbol(''),
      throwsArgumentError,
    );
    expect(
      () => FlutterJailbreakDetectionPlus.hasBreakpointAtSymbol(
        'dlsym',
        functionSize: -1,
      ),
      throwsArgumentError,
    );
    expect(calls, isEmpty);
  });

  test('denySymbolHook rejects empty symbols before platform calls', () async {
    await expectLater(
      FlutterJailbreakDetectionPlus.denySymbolHook(''),
      throwsArgumentError,
    );
    expect(calls, isEmpty);
  });
}
