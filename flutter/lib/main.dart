// Keep the stable Flutter Material library as the UI foundation while the SDK
// transitions its umbrella import to the separately packaged material_ui API.
// ignore: deprecated_member_use
import 'package:flutter/material.dart';

void main() => runApp(const IkarApp());

const bg = Color(0xFF080D0B);
const panel = Color(0xFF111A15);
const green = Color(0xFF45E078);
const muted = Color(0xFF9AA99F);

class IkarApp extends StatelessWidget {
  const IkarApp({super.key});

  @override
  Widget build(BuildContext context) => MaterialApp(
    title: 'IKAR Assistant',
    debugShowCheckedModeBanner: false,
    theme: ThemeData(
      brightness: Brightness.dark,
      scaffoldBackgroundColor: bg,
      colorScheme: ColorScheme.fromSeed(seedColor: green, brightness: Brightness.dark),
      useMaterial3: true,
    ),
    home: const DashboardPage(),
  );
}

class SecurityModule {
  const SecurityModule(this.title, this.description, this.icon, this.status);
  final String title;
  final String description;
  final IconData icon;
  final String status;
}

const modules = <SecurityModule>[
  SecurityModule('Antivirus local', 'SHA-256 et moteur YARA', Icons.shield_outlined, 'À valider'),
  SecurityModule('Téléchargements', 'Analyse des fichiers autorisés', Icons.download_outlined, 'À valider'),
  SecurityModule('Quarantaine', 'Chiffrement et restauration', Icons.lock_outline, 'En test'),
  SecurityModule('Pare-feu', 'Contrôle réseau Android', Icons.public, 'À connecter'),
  SecurityModule('Web Shield', 'Protection du navigateur IKAR', Icons.travel_explore, 'À valider'),
  SecurityModule('Confidentialité', 'Réduction du pistage', Icons.visibility_off_outlined, 'Planifié'),
  SecurityModule('Notifications', 'Alertes du téléphone', Icons.notifications_none, 'À valider'),
  SecurityModule('Assistant IA', 'Conversation et tâches', Icons.auto_awesome, 'À connecter'),
];

class DashboardPage extends StatelessWidget {
  const DashboardPage({super.key});

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(
      backgroundColor: bg,
      title: const Row(children: [
        Icon(Icons.security, color: green),
        SizedBox(width: 10),
        Text('IKAR', style: TextStyle(fontWeight: FontWeight.w900, letterSpacing: 2)),
        SizedBox(width: 8),
        Text('ASSISTANT', style: TextStyle(color: muted, fontSize: 11, letterSpacing: 1.2)),
      ]),
      actions: [
        IconButton(
          tooltip: 'Diagnostic',
          onPressed: () => Navigator.push(context, MaterialPageRoute(builder: (_) => const DiagnosticPage())),
          icon: const Icon(Icons.monitor_heart_outlined),
        ),
      ],
    ),
    body: SafeArea(
      child: CustomScrollView(slivers: [
        SliverPadding(
          padding: const EdgeInsets.fromLTRB(16, 12, 16, 8),
          sliver: SliverToBoxAdapter(
            child: Container(
              padding: const EdgeInsets.all(18),
              decoration: BoxDecoration(
                borderRadius: BorderRadius.circular(22),
                gradient: const LinearGradient(colors: [Color(0xFF183D27), Color(0xFF102018)]),
                border: Border.all(color: const Color(0xFF2C6942)),
              ),
              child: const Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                Text('CENTRE DE SÉCURITÉ', style: TextStyle(color: green, fontSize: 11, letterSpacing: 1.5, fontWeight: FontWeight.bold)),
                SizedBox(height: 10),
                Text('Votre téléphone,\\nsous surveillance.', style: TextStyle(fontSize: 24, height: 1.15, fontWeight: FontWeight.w800)),
                SizedBox(height: 10),
                Text('Validation des modules en cours. Aucun statut « protégé » sans vérification réelle.', style: TextStyle(color: Color(0xFFC2D3C7), height: 1.4)),
              ]),
            ),
          ),
        ),
        SliverPadding(
          padding: const EdgeInsets.fromLTRB(16, 14, 16, 8),
          sliver: SliverToBoxAdapter(
            child: Row(mainAxisAlignment: MainAxisAlignment.spaceBetween, children: [
              const Text('Modules de protection', style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold)),
              Text('${modules.length} modules', style: const TextStyle(color: muted, fontSize: 12)),
            ]),
          ),
        ),
        SliverPadding(
          padding: const EdgeInsets.fromLTRB(16, 4, 16, 24),
          sliver: SliverGrid(
            delegate: SliverChildBuilderDelegate((context, index) {
              final module = modules[index];
              return ModuleCard(module: module, onTap: () => Navigator.push(
                context, MaterialPageRoute(builder: (_) => ModulePage(module: module)),
              ));
            }, childCount: modules.length),
            gridDelegate: const SliverGridDelegateWithFixedCrossAxisCount(
              crossAxisCount: 2, crossAxisSpacing: 12, mainAxisSpacing: 12, childAspectRatio: 1.05,
            ),
          ),
        ),
      ]),
    ),
    bottomNavigationBar: NavigationBar(
      backgroundColor: panel,
      indicatorColor: green.withValues(alpha: 0.18),
      destinations: const [
        NavigationDestination(icon: Icon(Icons.dashboard_outlined), label: 'Accueil'),
        NavigationDestination(icon: Icon(Icons.chat_bubble_outline), label: 'Assistant'),
        NavigationDestination(icon: Icon(Icons.history), label: 'Historique'),
        NavigationDestination(icon: Icon(Icons.settings_outlined), label: 'Réglages'),
      ],
      onDestinationSelected: (index) {
        if (index != 0) {
          ScaffoldMessenger.of(context).showSnackBar(
            const SnackBar(content: Text('Écran en cours de migration : aucune fonction simulée n’est activée.')),
          );
        }
      },
    ),
  );
}

class ModuleCard extends StatelessWidget {
  const ModuleCard({super.key, required this.module, required this.onTap});
  final SecurityModule module;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) => Card(
    color: panel,
    elevation: 0,
    shape: RoundedRectangleBorder(
      borderRadius: BorderRadius.circular(18),
      side: const BorderSide(color: Color(0xFF26352B)),
    ),
    child: InkWell(
      borderRadius: BorderRadius.circular(18),
      onTap: onTap,
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Icon(module.icon, color: green, size: 27),
          const Spacer(),
          Text(module.title, style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 14)),
          const SizedBox(height: 5),
          Text(module.description, maxLines: 2, overflow: TextOverflow.ellipsis, style: const TextStyle(color: muted, fontSize: 11)),
          const SizedBox(height: 9),
          Text(module.status.toUpperCase(), style: const TextStyle(color: green, fontSize: 9, fontWeight: FontWeight.w800)),
        ]),
      ),
    ),
  );
}

class ModulePage extends StatelessWidget {
  const ModulePage({super.key, required this.module});
  final SecurityModule module;

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: Text(module.title)),
    body: Padding(
      padding: const EdgeInsets.all(20),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Icon(module.icon, color: green, size: 42),
        const SizedBox(height: 16),
        Text(module.description, style: const TextStyle(fontSize: 18, fontWeight: FontWeight.w600)),
        const SizedBox(height: 12),
        const Text('Cette page est une structure Flutter. Le moteur Android correspondant doit être relié et testé avant d’annoncer que la protection est active.', style: TextStyle(color: muted, height: 1.5)),
        const SizedBox(height: 18),
        Text('État actuel : ${module.status}', style: const TextStyle(color: green, fontWeight: FontWeight.bold)),
      ]),
    ),
  );
}

class DiagnosticPage extends StatelessWidget {
  const DiagnosticPage({super.key});

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: const Text('Diagnostic IKAR')),
    body: const Padding(
      padding: EdgeInsets.all(20),
      child: Text('Les diagnostics Android natifs seront reliés par des canaux de plateforme. Cette maquette ne lit pas encore les états réels du téléphone.', style: TextStyle(color: muted, height: 1.5)),
    ),
  );
}
