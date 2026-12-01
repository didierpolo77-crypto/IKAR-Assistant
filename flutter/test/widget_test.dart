// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:ikar_assistant/main.dart';

void main() {
  testWidgets('dashboard exposes security modules without claiming active protection', (tester) async {
    await tester.pumpWidget(const IkarApp());

    expect(find.text('IKAR'), findsOneWidget);
    expect(find.text('Modules de protection'), findsOneWidget);
    expect(find.text('Antivirus local'), findsOneWidget);
    expect(find.textContaining('Aucun statut « protégé »'), findsOneWidget);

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

  testWidgets('diagnostic page renders verified native status responses', (tester) async {
    tester.view.physicalSize = const Size(800, 2400);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    const channel = MethodChannel('com.ikar.assistant/native');
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'getDeviceInfo') {
        return {
          'ok': true,
          'data': {
            'androidSdk': 34,
            'appVersion': '0.70.0',
            'supportedAbis': ['armeabi-v7a'],
            'versionCode': 70,
            'packageName': 'com.ikar.assistant',
          },
        };
      }
      if (call.method == 'getSecurityCapabilities') {
        return {
          'ok': true,
          'data': {
            'yaraNativeAvailable': true,
            'yaraRuleFiles': 1,
            'notificationListenerEnabled': false,
            'usageAccessGranted': false,
            'vpnConsentGranted': false,
          },
        };
      }
      if (call.method == 'getStorageAccessStatus') {
        return {
          'ok': true,
          'data': {
            'allFilesAccessGranted': false,
            'permissionName': 'Accès à tous les fichiers',
            'scope': 'Stockage partagé accessible',
            'limitations': ['Zones privées Android inaccessibles'],
          },
        };
      }
      if (call.method == 'getDownloadMonitoringStatus') {
        return {
          'ok': true,
          'data': {
            'enabled': false,
            'folderAuthorized': false,
            'schedule': 'WorkManager — 15 minutes minimum',
            'scope': 'Dossier partagé autorisé',
          },
        };
      }
      if (call.method == 'getFirewallStatus') {
        return {
          'ok': true,
          'data': {
            'dnsFirewallRunning': false,
            'mode': 'IPv4 DNS uniquement',
            'limitations': ['HTTPS non déchiffré'],
          },
        };
      }
      return null;
    });
    addTearDown(() => TestDefaultBinaryMessengerBinding.instance
        .defaultBinaryMessenger.setMockMethodCallHandler(channel, null));

    await tester.pumpWidget(const IkarApp());
    await tester.tap(find.byTooltip('Diagnostic'));
    await tester.pumpAndSettle();

    expect(find.text('Version Android (API)'), findsOneWidget);
    expect(find.text('armeabi-v7a'), findsOneWidget);
    expect(find.text('Moteur YARA natif'), findsOneWidget);
    expect(find.text('Disponible'), findsOneWidget);
    expect(find.text('ACCÈS AU STOCKAGE'), findsOneWidget);
    expect(find.text('Autoriser l’accès étendu au stockage'), findsOneWidget);
    expect(find.text('ÉTAT DU PARE-FEU DNS'), findsOneWidget);
    await tester.scrollUntilVisible(
      find.text('Configurer l’accès aux notifications'),
      250,
      scrollable: find.byType(Scrollable).last,
    );
    expect(find.text('Configurer l’accès aux notifications'), findsOneWidget);
  });

  testWidgets('module detail clearly identifies native integration as pending', (tester) async {
    tester.view.physicalSize = const Size(800, 1200);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    await tester.pumpWidget(const IkarApp());

    await tester.tap(find.text('Antivirus local'));
    await tester.pumpAndSettle();

    expect(find.textContaining('La surveillance automatique des fichiers'), findsOneWidget);
    expect(find.text('État actuel : À valider'), findsOneWidget);
  });
}
