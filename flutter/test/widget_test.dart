// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:ikar_assistant/main.dart';

void main() {
  testWidgets('dashboard displays real security modules and honest status', (tester) async {
    // Return immediately for native status calls: widget tests must not leave
    // callNative's production timeout timers pending in the fake-async clock.
    const channel = MethodChannel('com.ikar.assistant/native');
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async =>
            {'ok': true, 'data': <String, dynamic>{}});
    addTearDown(() => TestDefaultBinaryMessengerBinding.instance
        .defaultBinaryMessenger.setMockMethodCallHandler(channel, null));

    await tester.pumpWidget(const IkarApp());

    expect(find.text('IKAR'), findsOneWidget);
    expect(find.text('Modules de protection'), findsOneWidget);
    expect(find.text('CENTRE DE SÉCURITÉ'), findsOneWidget);
    expect(find.text('Antivirus local'), findsOneWidget);
    expect(find.text('ÉTAT RÉEL DANS LE TABLEAU'), findsOneWidget);

    await tester.scrollUntilVisible(
      find.text('Pare-feu'),
      250,
      scrollable: find.byType(Scrollable).first,
    );
    expect(find.text('Pare-feu'), findsOneWidget);
    await tester.scrollUntilVisible(
      find.text('Web Shield'),
      250,
      scrollable: find.byType(Scrollable).first,
    );
    expect(find.text('Web Shield'), findsOneWidget);
  });

  testWidgets('diagnostic renders the current Android capability fields', (tester) async {
    const channel = MethodChannel('com.ikar.assistant/native');
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
      switch (call.method) {
        case 'getDeviceInfo':
          return {'ok': true, 'data': {
            'androidSdk': 34, 'appVersion': '0.70.0',
            'supportedAbis': ['armeabi-v7a'], 'versionCode': 70,
            'packageName': 'com.ikar.assistant',
          }};
        case 'getYaraDatabaseStatus':
          return {'ok': true, 'data': {
            'installed': true, 'version': 'test-release',
            'status': 'Base de test', 'engineAvailable': true,
            'ruleFilesOnDisk': 12, 'validatedRuleFiles': 12,
            'updatedAt': 0, 'archiveBytes': 1024,
            'expandedBytes': 4096, 'sha256': 'a' * 64,
          }};
        case 'getSecurityCapabilities':
          return {'ok': true, 'data': {
            'yaraNativeAvailable': true, 'yaraRuleFiles': 1,
            'notificationListenerEnabled': false, 'usageAccessGranted': false,
            'vpnConsentGranted': false,
          }};
        case 'getFirewallStatus':
          return {'ok': true, 'data': {
            'dnsFirewallRunning': false, 'mode': 'IPv4 DNS uniquement',
            'limitations': ['HTTPS non déchiffré'],
          }};
        case 'getDownloadMonitoringStatus':
          return {'ok': true, 'data': {
            'enabled': false, 'folderAuthorized': false,
            'schedule': 'WorkManager — 15 minutes minimum',
            'scope': 'Dossier partagé autorisé',
          }};
        case 'getStorageAccessStatus':
          return {'ok': true, 'data': {
            'allFilesAccessGranted': false,
            'permissionName': 'Accès à tous les fichiers',
            'scope': 'Stockage partagé accessible',
            'limitations': ['Zones privées Android inaccessibles'],
          }};
        case 'getStartupDiagnostics':
          return {'ok': true, 'data': {
            'lastSuccessfulStep': 'test', 'lastFailedStep': '',
            'failureCount': 0, 'bootFailureCount': 0,
            'lastBootFailedStep': '',
          }};
        case 'getRuntimeAccessStatus':
          return {'ok': true, 'data': {
            'androidSdk': 34, 'batteryOptimizationExempt': false,
            'powerSaveMode': false, 'notificationListenerEnabled': false,
            'postNotificationsGranted': false, 'selectedFolderAuthorized': false,
            'allFilesAccessGranted': false,
            'backgroundPolicy': 'WorkManager',
          }};
        case 'getPublicIntelStatus':
          return {'ok': true, 'data': {'hashCount': 0, 'cveCount': 0, 'generatedAt': '', 'status': 'Catalogue de test'}};
        case 'getThreatIntelStatus':
          return {'ok': true, 'data': {
            'malwareBazaarCount': 0, 'malwareBazaarLastSync': 0,
            'malwareBazaarStatus': 'Pas encore synchronisée',
            'malwareBazaarKeyConfigured': false, 'urlhausUrlCount': 0,
            'urlhausHashCount': 0, 'urlhausLastSync': 0,
            'urlhausStatus': 'Pas encore synchronisée', 'urlhausKeyConfigured': false,
            'threatFoxCount': 0, 'threatFoxActiveCount': 0,
            'threatFoxLastSync': 0, 'threatFoxStatus': 'Pas encore synchronisée',
            'threatFoxKeyConfigured': false,
          }};
        default:
          return null;
      }
    });
    addTearDown(() => TestDefaultBinaryMessengerBinding.instance
        .defaultBinaryMessenger.setMockMethodCallHandler(channel, null));

    await tester.pumpWidget(const IkarApp());
    await tester.tap(find.byTooltip('Diagnostic'));
    await tester.pumpAndSettle();

    expect(find.text('Diagnostic IKAR'), findsOneWidget);
    expect(find.text('Android API'), findsOneWidget);
    expect(find.text('34'), findsOneWidget);
    expect(find.text('Version IKAR'), findsOneWidget);
    expect(find.text('armeabi-v7a'), findsOneWidget);
    expect(find.text('YARA natif'), findsOneWidget);
    expect(find.text('Disponible'), findsOneWidget);
    await tester.scrollUntilVisible(
      find.text('Vérifier les restrictions batterie Android'),
      220,
      scrollable: find.byType(Scrollable).first,
    );
    expect(find.text('Vérifier les restrictions batterie Android'), findsOneWidget);
    await tester.scrollUntilVisible(
      find.text('Configurer la lecture des notifications'),
      180,
      scrollable: find.byType(Scrollable).first,
    );
    expect(find.text('Configurer la lecture des notifications'), findsOneWidget);
  });

  testWidgets('antivirus screen exposes the manual file scan action', (tester) async {
    // The antivirus page loads native status asynchronously. Mock every
    // unneeded method so no unresolved MethodChannel call keeps a timeout alive.
    const channel = MethodChannel('com.ikar.assistant/native');
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async =>
            {'ok': true, 'data': <String, dynamic>{}});
    addTearDown(() => TestDefaultBinaryMessengerBinding.instance
        .defaultBinaryMessenger.setMockMethodCallHandler(channel, null));

    await tester.pumpWidget(const IkarApp());

    final antivirusCard = find.text('Antivirus local');
    await tester.ensureVisible(antivirusCard);
    await tester.pump(const Duration(milliseconds: 500));
    await tester.tap(antivirusCard);
    // Let the route transition finish without waiting on unrelated repeating animations.
    await tester.pump(const Duration(milliseconds: 700));

    expect(find.text('SHA-256, YARA et contrôle des APK installés'), findsOneWidget);
    expect(find.textContaining('APK installés'), findsWidgets);
    final manualScanAction = find.text('Analyser un fichier choisi');
    await tester.scrollUntilVisible(
      manualScanAction,
      220,
      scrollable: find.byType(Scrollable).first,
    );
    expect(manualScanAction, findsOneWidget);
    expect(find.text('Analyser les applications installées'), findsOneWidget);
  });


  testWidgets('antivirus schedules a background scan of installed apps', (tester) async {
    const channel = MethodChannel('com.ikar.assistant/native');
    var scanRequested = false;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
      switch (call.method) {
        case 'getInstalledAppScanStatus':
          return {'ok': true, 'data': {
            'lastScanAt': 0, 'packagesScanned': 0, 'apkFilesScanned': 0,
            'detections': 0, 'unscanned': 0, 'partial': 0,
            'schedule': 'Analyse hebdomadaire en charge',
          }};
        case 'scanInstalledAppsNow':
          scanRequested = true;
          return {'ok': true, 'data': {'scheduled': true, 'message': 'Analyse mise en file d’attente.'}};
        default:
          return null;
      }
    });
    addTearDown(() => TestDefaultBinaryMessengerBinding.instance
        .defaultBinaryMessenger.setMockMethodCallHandler(channel, null));

    await tester.pumpWidget(const IkarApp());
    final card = find.text('Antivirus local');
    await tester.ensureVisible(card);
    await tester.pumpAndSettle();
    await tester.tap(card);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Analyser les applications installées'));
    await tester.pumpAndSettle();

    expect(scanRequested, isTrue);
    expect(find.text('Analyse mise en file d’attente.'), findsOneWidget);
  });

  testWidgets('Smart Scan schedules installed apps and authorized shared storage', (tester) async {
    const channel = MethodChannel('com.ikar.assistant/native');
    var smartScanRequested = false;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
      switch (call.method) {
        case 'getInstalledAppScanStatus':
          return {'ok': true, 'data': <String, dynamic>{'lastScanAt': 0}};
        case 'getDownloadMonitoringStatus':
          return {'ok': true, 'data': <String, dynamic>{
            'enabled': true, 'scope': 'Stockage partagé autorisé',
            'lastCompletedAt': 0, 'lastScannedCount': 0,
            'lastFlaggedCount': 0, 'lastUnscannedCount': 0,
          }};
        case 'smartScanNow':
          smartScanRequested = true;
          return {'ok': true, 'data': {
            'scheduled': true,
            'sharedStorageScheduled': true,
            'message': 'Smart Scan programmé pour le test.',
          }};
        default:
          return {'ok': true, 'data': <String, dynamic>{}};
      }
    });
    addTearDown(() => TestDefaultBinaryMessengerBinding.instance
        .defaultBinaryMessenger.setMockMethodCallHandler(channel, null));

    await tester.pumpWidget(const IkarApp());
    final card = find.text('Antivirus local');
    await tester.ensureVisible(card);
    await tester.pumpAndSettle();
    await tester.tap(card);
    await tester.pumpAndSettle();
    final action = find.widgetWithText(
      FilledButton,
      'Lancer Smart Scan (applications + stockage autorisé)',
    );
    await tester.ensureVisible(action);
    await tester.tap(action);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 100));
    await tester.pumpAndSettle();

    expect(smartScanRequested, isTrue);
  });

  testWidgets('Web Shield manages shared blocked domains', (tester) async {
    const channel = MethodChannel('com.ikar.assistant/native');
    final hosts = <String>['bad.example'];
    var added = false;
    var removed = false;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
      switch (call.method) {
        case 'getBlockedHosts':
          return {'ok': true, 'data': {'hosts': List<String>.from(hosts)}};
        case 'addBlockedHost':
          added = true;
          hosts.add(call.arguments['host'] as String);
          return {'ok': true, 'data': {'hosts': List<String>.from(hosts)}};
        case 'removeBlockedHost':
          removed = true;
          hosts.remove(call.arguments['host'] as String);
          return {'ok': true, 'data': {'hosts': List<String>.from(hosts)}};
        default:
          return {'ok': true, 'data': <String, dynamic>{}};
      }
    });
    addTearDown(() => TestDefaultBinaryMessengerBinding.instance
        .defaultBinaryMessenger.setMockMethodCallHandler(channel, null));

    await tester.pumpWidget(const IkarApp());
    final card = find.text('Web Shield');
    await tester.scrollUntilVisible(
      card,
      220,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pump(const Duration(milliseconds: 500));
    await tester.tap(card);
    await tester.pump(const Duration(milliseconds: 700));

    await tester.pumpAndSettle();
    final domainField = find.byType(TextField);
    await tester.ensureVisible(domainField);
    await tester.enterText(domainField, 'evil.example');
    await tester.tap(find.byTooltip('Ajouter le domaine'));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 100));
    await tester.pumpAndSettle();

    expect(added, isTrue);
    expect(hosts, contains('evil.example'));

    final removeAction = find.byTooltip('Retirer de la liste').first;
    await tester.scrollUntilVisible(
      removeAction,
      180,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.tap(removeAction);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 100));
    await tester.pumpAndSettle();
    expect(removed, isTrue);
    expect(hosts, isNot(contains('bad.example')));
  });

  testWidgets('quarantine screen explains encrypted-copy behavior and actions', (tester) async {
    const channel = MethodChannel('com.ikar.assistant/native');
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'listQuarantine') {
        return {'ok': true, 'data': {'items': <dynamic>[]} };
      }
      return null;
    });
    addTearDown(() => TestDefaultBinaryMessengerBinding.instance
        .defaultBinaryMessenger.setMockMethodCallHandler(channel, null));

    await tester.pumpWidget(const IkarApp());
    final quarantineCard = find.text('Quarantaine');
    await tester.scrollUntilVisible(
      quarantineCard,
      220,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
    await tester.tap(quarantineCard);
    await tester.pumpAndSettle();

    expect(find.text('Créer une copie chiffrée d’un fichier'), findsOneWidget);
    expect(find.text('Actualiser la liste'), findsOneWidget);
    expect(find.textContaining('ne supprime pas automatiquement'), findsOneWidget);
    expect(find.textContaining('Aucune copie chiffrée trouvée'), findsOneWidget);
  });

  testWidgets('assistant chat calls the native offline engine', (tester) async {
    const channel = MethodChannel('com.ikar.assistant/native');
    var called = false;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'chat') {
        called = true;
        expect(call.arguments['message'], 'Bonjour IKAR');
        return {'ok': true, 'data': {
          'answer': 'Bonjour. Je suis le moteur natif IKAR.',
          'mode': 'offline-native',
        }};
      }
      return null;
    });
    addTearDown(() => TestDefaultBinaryMessengerBinding.instance
        .defaultBinaryMessenger.setMockMethodCallHandler(channel, null));

    await tester.pumpWidget(const MaterialApp(home: AssistantChatPage()));
    await tester.enterText(find.byType(TextField), 'Bonjour IKAR');
    await tester.tap(find.byTooltip('Envoyer'));
    await tester.pump();
    await tester.pumpAndSettle();

    expect(called, isTrue);
    expect(find.text('Bonjour. Je suis le moteur natif IKAR.'), findsOneWidget);
  });

  testWidgets('assistant connection button tests backend without manual API token entry', (tester) async {
    const channel = MethodChannel('com.ikar.assistant/native');
    var connectionTestCalled = false;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
      switch (call.method) {
        case 'getAiApiStatus':
          return {'ok': true, 'data': {'configured': false, 'provider': 'gemini'}};
        case 'testAiConnection':
          connectionTestCalled = true;
          return {'ok': true, 'data': {'model': 'gemini-flash'}};
        default:
          return null;
      }
    });
    addTearDown(() => TestDefaultBinaryMessengerBinding.instance
        .defaultBinaryMessenger.setMockMethodCallHandler(channel, null));

    await tester.pumpWidget(const MaterialApp(home: AssistantChatPage()));
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('Tester la connexion IA'));
    await tester.pump();
    await tester.pumpAndSettle();

    expect(connectionTestCalled, isTrue);
    expect(find.text('Enregistrer le jeton'), findsNothing);
    expect(find.text('Connexion au modèle IA'), findsNothing);
    expect(tester.takeException(), isNull);
  });


  testWidgets('diagnostic displays recent startup events and failure details', (tester) async {
    const channel = MethodChannel('com.ikar.assistant/native');
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
      switch (call.method) {
        case 'getDeviceInfo':
          return {'ok': true, 'data': {'androidSdk': 34, 'appVersion': '0.70.0', 'supportedAbis': ['armeabi-v7a']}};
        case 'getSecurityCapabilities':
          return {'ok': true, 'data': {'yaraNativeAvailable': true, 'yaraRuleFiles': 1}};
        case 'getYaraDatabaseStatus':
          return {'ok': true, 'data': {'installed': true, 'version': 'test', 'ruleFilesOnDisk': 1, 'validatedRuleFiles': 1, 'signatureCount': 10, 'expandedBytes': 1024, 'sha256': 'a' * 64, 'status': 'OK'}};
        case 'getFirewallStatus':
          return {'ok': true, 'data': {'dnsFirewallRunning': false}};
        case 'getDownloadMonitoringStatus':
          return {'ok': true, 'data': {'enabled': false}};
        case 'getStorageAccessStatus':
          return {'ok': true, 'data': {'allFilesAccessGranted': false, 'treeUriGranted': false}};
        case 'getPublicIntelStatus':
          return {'ok': true, 'data': {'hashCount': 0, 'cveCount': 0, 'status': 'pending'}};
        case 'getThreatIntelStatus':
          return {'ok': true, 'data': {'malwareBazaarCount': 0, 'urlhausUrlCount': 0, 'urlhausHashCount': 0, 'threatFoxCount': 0, 'threatFoxActiveCount': 0}};
        case 'getRuntimeAccessStatus':
          return {'ok': true, 'data': {'batteryOptimizationExempt': false, 'powerSaveMode': false, 'postNotificationsGranted': false, 'notificationListenerEnabled': false}};
        case 'getStartupDiagnostics':
          return {'ok': true, 'data': {
            'lastSuccessfulStep': 'flutter_engine_ready',
            'lastFailedStep': 'hev_tunnel_start',
            'lastFailureType': 'UnsatisfiedLinkError',
            'lastFailureMessage': 'Bibliothèque native indisponible',
            'failureCount': 1,
            'bootFailureCount': 0,
            'recentEvents': [
              {'step': 'flutter_engine_ready', 'success': true, 'at': 1796745600000, 'errorType': '', 'message': ''},
              {'step': 'hev_tunnel_start', 'success': false, 'at': 1796745660000, 'errorType': 'UnsatisfiedLinkError', 'message': 'Bibliothèque native indisponible'},
            ],
          }};
        default:
          return null;
      }
    });
    addTearDown(() => TestDefaultBinaryMessengerBinding.instance
        .defaultBinaryMessenger.setMockMethodCallHandler(channel, null));

    await tester.pumpWidget(const IkarApp());
    await tester.tap(find.byTooltip('Diagnostic'));
    await tester.pumpAndSettle();

    expect(find.text('HISTORIQUE DES 40 DERNIERS ÉVÉNEMENTS'), findsOneWidget);
    // The startup timeline is directly below the startup summary at the top.
    // Keep the list at its initial position so lazy/off-screen children remain visible.
    expect(find.text('hev_tunnel_start'), findsNWidgets(2));
    expect(find.textContaining('UnsatisfiedLinkError'), findsNWidgets(2));
    expect(find.textContaining('Bibliothèque native indisponible'), findsNWidgets(2));
    expect(find.text('flutter_engine_ready'), findsNWidgets(2));
  });


  testWidgets('storage module exposes live access status and runs a real diagnostic', (tester) async {
    const channel = MethodChannel('com.ikar.assistant/native');
    var diagnosticCalled = false;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
      switch (call.method) {
        case 'getStorageAccessStatus':
          return {'ok': true, 'data': {
            'allFilesAccessGranted': false,
            'treeUriGranted': true,
            'scope': 'Dossier partagé choisi par l’utilisateur',
            'limitations': ['Les dossiers privés des autres applications restent inaccessibles'],
          }};
        case 'diagnoseStorageAccess':
          diagnosticCalled = true;
          return {'ok': true, 'data': {
            'readable': true,
            'scope': 'Dossier partagé choisi par l’utilisateur',
            'childrenFound': 3,
            'detail': 'Lecture de test réussie',
          }};
        default:
          return null;
      }
    });
    addTearDown(() => TestDefaultBinaryMessengerBinding.instance
        .defaultBinaryMessenger.setMockMethodCallHandler(channel, null));

    await tester.pumpWidget(const IkarApp());
    final card = find.text('Stockage');
    await tester.scrollUntilVisible(card, 220, scrollable: find.byType(Scrollable).first);
    await tester.pumpAndSettle();
    await tester.tap(card);
    await tester.pumpAndSettle();

    expect(find.text('Accès étendu à tous les fichiers'), findsOneWidget);
    expect(find.text('Dossier sélectionné'), findsOneWidget);
    final diagnostic = find.text('Tester réellement l’accès au stockage');
    await tester.ensureVisible(diagnostic);
    await tester.tap(diagnostic);
    await tester.pumpAndSettle();

    expect(diagnosticCalled, isTrue);
    expect(find.textContaining('lecture confirmée'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

}
