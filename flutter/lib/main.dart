// Keep the stable Flutter Material library as the UI foundation while the SDK
// transitions its umbrella import to the separately packaged material_ui API.
// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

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
                Text('Votre téléphone,\nsous surveillance.', style: TextStyle(fontSize: 24, height: 1.15, fontWeight: FontWeight.w800)),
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

  static const _native = MethodChannel('com.ikar.assistant/native');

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
        const Text('La surveillance automatique des fichiers nécessite une autorisation initiale du dossier partagé. IKAR analyse ensuite ce dossier en arrière-plan, dans les limites d’Android.', style: TextStyle(color: muted, height: 1.5)),
        const SizedBox(height: 18),
        Text('État actuel : ${module.status}', style: const TextStyle(color: green, fontWeight: FontWeight.bold)),
        if (module.title == 'Téléchargements') ...[
          const SizedBox(height: 20),
          SizedBox(
            width: double.infinity,
            child: FilledButton.icon(
              icon: const Icon(Icons.folder_open),
              label: const Text('Autoriser le dossier Téléchargements'),
              onPressed: () async {
                try {
                  await _native.invokeMethod<void>('chooseDownloadFolder');
                  if (context.mounted) {
                    ScaffoldMessenger.of(context).showSnackBar(
                      const SnackBar(content: Text('Choisis le dossier Téléchargements dans Android pour activer la surveillance automatique.')),
                    );
                  }
                } on PlatformException catch (error) {
                  if (context.mounted) {
                    ScaffoldMessenger.of(context).showSnackBar(
                      SnackBar(content: Text('Impossible d’ouvrir le sélecteur : ${error.message ?? error.code}')),
                    );
                  }
                }
              },
            ),
          ),
        ],
      ]),
    ),
  );
}

class DiagnosticPage extends StatelessWidget {
  const DiagnosticPage({super.key});

  static const _native = MethodChannel('com.ikar.assistant/native');

  Future<Map<String, dynamic>> _loadStatus() async {
    final deviceEnvelope = await _native.invokeMapMethod<String, dynamic>('getDeviceInfo');
    final securityEnvelope = await _native.invokeMapMethod<String, dynamic>('getSecurityCapabilities');
    final firewallEnvelope = await _native.invokeMapMethod<String, dynamic>('getFirewallStatus');
    final downloadEnvelope = await _native.invokeMapMethod<String, dynamic>('getDownloadMonitoringStatus');
    final storageEnvelope = await _native.invokeMapMethod<String, dynamic>('getStorageAccessStatus');
    if (deviceEnvelope?['ok'] != true || securityEnvelope?['ok'] != true || firewallEnvelope?['ok'] != true || downloadEnvelope?['ok'] != true || storageEnvelope?['ok'] != true) {
      throw PlatformException(
        code: 'NATIVE_STATUS_UNAVAILABLE',
        message: 'Android n’a pas fourni un état vérifiable.',
      );
    }
    return {
      'device': Map<String, dynamic>.from(deviceEnvelope!['data'] as Map),
      'security': Map<String, dynamic>.from(securityEnvelope!['data'] as Map),
      'firewall': Map<String, dynamic>.from(firewallEnvelope!['data'] as Map),
      'downloads': Map<String, dynamic>.from(downloadEnvelope!['data'] as Map),
      'storage': Map<String, dynamic>.from(storageEnvelope!['data'] as Map),
    };
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: const Text('Diagnostic IKAR')),
    body: FutureBuilder<Map<String, dynamic>>(
      future: _loadStatus(),
      builder: (context, snapshot) {
        if (snapshot.connectionState == ConnectionState.waiting) {
          return const Center(child: CircularProgressIndicator());
        }
        if (snapshot.hasError || !snapshot.hasData) {
          return const Padding(
            padding: EdgeInsets.all(20),
            child: Text(
              'Diagnostic Android indisponible. Ouvre cette page dans l’APK IKAR intégrant Flutter pour lire les capacités réelles du téléphone.',
              style: TextStyle(color: muted, height: 1.5),
            ),
          );
        }
        final device = snapshot.data!['device'] as Map<String, dynamic>;
        final security = snapshot.data!['security'] as Map<String, dynamic>;
        final firewall = snapshot.data!['firewall'] as Map<String, dynamic>;
        final downloads = snapshot.data!['downloads'] as Map<String, dynamic>;
        final storage = snapshot.data!['storage'] as Map<String, dynamic>;
        return ListView(
          padding: const EdgeInsets.all(20),
          children: [
            const Text('APPAREIL', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
            const SizedBox(height: 8),
            _DiagnosticRow('Version Android (API)', '${device['androidSdk']}'),
            _DiagnosticRow('Version IKAR', '${device['appVersion']}'),
            _DiagnosticRow('ABI', (device['supportedAbis'] as List).join(', ')),
            const SizedBox(height: 20),
            const Text('CAPACITÉS DE SÉCURITÉ', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
            const SizedBox(height: 8),
            _DiagnosticRow('Moteur YARA natif', security['yaraNativeAvailable'] == true ? 'Disponible' : 'Indisponible'),
            _DiagnosticRow('Fichiers de règles YARA', '${security['yaraRuleFiles']}'),
            _DiagnosticRow('Accès aux notifications', security['notificationListenerEnabled'] == true ? 'Autorisé' : 'Non autorisé'),
            _DiagnosticRow('Accès aux statistiques', security['usageAccessGranted'] == true ? 'Autorisé' : 'Non autorisé'),
            _DiagnosticRow('Consentement VPN', security['vpnConsentGranted'] == true ? 'Accordé' : 'Non accordé'),
            const SizedBox(height: 20),
            const Text('ACCÈS AU STOCKAGE', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
            const SizedBox(height: 8),
            _DiagnosticRow('Accès à tous les fichiers', storage['allFilesAccessGranted'] == true ? 'Autorisé' : 'Non autorisé'),
            Text('${storage['scope']}', style: const TextStyle(color: muted, height: 1.4)),
            if (storage['limitations'] is List)
              ...((storage['limitations'] as List).map((item) => Padding(
                padding: const EdgeInsets.only(top: 5),
                child: Text('• $item', style: const TextStyle(color: muted, height: 1.35)),
              ))),
            const SizedBox(height: 8),
            FilledButton.icon(
              onPressed: () async {
                try {
                  await _native.invokeMethod('requestAllFilesAccess');
                } on PlatformException catch (error) {
                  if (context.mounted) {
                    ScaffoldMessenger.of(context).showSnackBar(
                      SnackBar(content: Text('Paramètres de stockage indisponibles : ${error.message ?? error.code}')),
                    );
                  }
                }
              },
              icon: const Icon(Icons.folder_managed),
              label: const Text('Autoriser l’accès étendu au stockage'),
            ),
            const SizedBox(height: 20),
            const Text('SURVEILLANCE AUTOMATIQUE DES FICHIERS', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
            const SizedBox(height: 8),
            _DiagnosticRow('Dossier autorisé', downloads['folderAuthorized'] == true ? 'Oui' : 'Non'),
            _DiagnosticRow('Surveillance', downloads['enabled'] == true ? 'Planifiée' : 'En attente d’autorisation'),
            _DiagnosticRow('Cadence', '${downloads['schedule']}'),
            const SizedBox(height: 20),
            const Text('ÉTAT DU PARE-FEU DNS', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
            const SizedBox(height: 8),
            _DiagnosticRow('Tunnel DNS', firewall['dnsFirewallRunning'] == true ? 'Déclaré actif' : 'Arrêté'),
            _DiagnosticRow('Mode', '${firewall['mode'] ?? 'Inconnu'}'),
            if (firewall['limitations'] is List)
              ...((firewall['limitations'] as List).map((item) => Padding(
                padding: const EdgeInsets.only(top: 6),
                child: Text('• $item', style: const TextStyle(color: muted, height: 1.35)),
              ))),
            const SizedBox(height: 20),
            const Text('AUTORISATIONS ANDROID', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
            const SizedBox(height: 8),
            FilledButton.icon(
              onPressed: () async { await _native.invokeMethod('openNotificationAccessSettings'); },
              icon: const Icon(Icons.notifications_active_outlined),
              label: const Text('Configurer l’accès aux notifications'),
            ),
            const SizedBox(height: 8),
            OutlinedButton.icon(
              onPressed: () async { await _native.invokeMethod('openUsageAccessSettings'); },
              icon: const Icon(Icons.query_stats),
              label: const Text('Configurer l’accès aux statistiques'),
            ),
            const SizedBox(height: 12),
            const Text(
              'Ces informations décrivent les capacités et autorisations détectées. Elles ne signifient pas que toutes les protections sont actives. Le statut du tunnel doit être confirmé par le service Android.',
              style: TextStyle(color: muted, height: 1.5),
            ),
          ],
        );
      },
    ),
  );
}

class _DiagnosticRow extends StatelessWidget {
  const _DiagnosticRow(this.label, this.value);
  final String label;
  final String value;

  @override
  Widget build(BuildContext context) => Padding(
    padding: const EdgeInsets.symmetric(vertical: 7),
    child: Row(
      mainAxisAlignment: MainAxisAlignment.spaceBetween,
      children: [
        Expanded(child: Text(label, style: const TextStyle(color: muted))),
        const SizedBox(width: 12),
        Flexible(child: Text(value, textAlign: TextAlign.end, style: const TextStyle(fontWeight: FontWeight.w600))),
      ],
    ),
  );
}
