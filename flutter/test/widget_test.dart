import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:ikar_assistant/main.dart';

void main() {
  testWidgets('dashboard exposes security modules without claiming active protection', (tester) async {
    await tester.pumpWidget(const IkarApp());

    expect(find.text('IKAR'), findsOneWidget);
    expect(find.text('Modules de protection'), findsOneWidget);
    expect(find.text('Antivirus local'), findsOneWidget);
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
    expect(find.textContaining('Aucun statut'), findsOneWidget);
  });

  testWidgets('module detail clearly identifies native integration as pending', (tester) async {
    await tester.pumpWidget(const IkarApp());
    await tester.tap(find.text('Antivirus local'));
    await tester.pumpAndSettle();

    expect(find.textContaining('structure Flutter'), findsOneWidget);
    expect(find.text('État actuel : À valider'), findsOneWidget);
  });
}
