// ignore: deprecated_member_use
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

void main() => runApp(const IkarApp());

const bg = Color(0xFF080D0B);
const panel = Color(0xFF111A15);
const green = Color(0xFF45E078);
const muted = Color(0xFF9AA99F);
const native = MethodChannel('com.ikar.assistant/native');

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
  final String title, description, status;
  final IconData icon;
}

const modules = <SecurityModule>[
  SecurityModule('Antivirus local', 'SHA-256, YARA et contrôle des APK installés', Icons.shield_outlined, 'État réel dans le tableau'),
  SecurityModule('Téléchargements', 'Analyse des fichiers autorisés', Icons.download_outlined, 'Dossier à autoriser'),
  SecurityModule('Stockage', 'Accès partagé, diagnostic et autorisations Android', Icons.folder_open_outlined, 'Autorisation Android'),
  SecurityModule('Quarantaine', 'Copies chiffrées et restauration', Icons.lock_outline, 'Coffre local chiffré'),
  SecurityModule('Pare-feu', 'Tunnel réseau IPv4/IPv6 et règles par application, domaine, IP ou port', Icons.public, 'Arrêté par défaut'),
  SecurityModule('Web Shield', 'Filtrage DNS global, réputation des domaines et protection du navigateur', Icons.travel_explore, 'DNS sécurisé + réputation Web'),
  SecurityModule('Confidentialité', 'Blocage de pisteurs dans IKAR', Icons.visibility_off_outlined, 'Navigateur IKAR uniquement'),
  SecurityModule('Notifications', 'Alertes du téléphone', Icons.notifications_none, 'Autorisation Android requise'),
  SecurityModule('Assistant IA', 'Conversation avec le moteur natif IKAR', Icons.auto_awesome, 'Local / en ligne selon connexion'),
];

Future<Map<String, dynamic>> callNative(String method, [Map<String, dynamic>? args]) async {
  // A stalled Android service must never leave a Flutter screen waiting forever.
  // The native operation may finish later, but the UI receives a bounded failure.
  final Map<String, dynamic>? envelope;
  try {
    envelope = await native
        .invokeMapMethod<String, dynamic>(method, args)
        .timeout(const Duration(seconds: 15));
  } on TimeoutException {
    throw Exception('Le service Android « $method » ne répond pas après 15 secondes. Réessaie ; les autres modules restent accessibles.');
  } on PlatformException catch (error) {
    throw Exception(error.message ?? 'Erreur du service Android « $method ».');
  }
  if (envelope == null) throw Exception('Android n’a retourné aucune réponse pour « $method ».');
  if (envelope['ok'] != true) {
    final rawError = envelope['error'];
    final error = rawError is Map ? Map<String, dynamic>.from(rawError) : <String, dynamic>{};
    throw Exception(error['message'] ?? error['code'] ?? 'Action Android impossible.');
  }
  final data = envelope['data'];
  return data is Map ? Map<String, dynamic>.from(data) : <String, dynamic>{};
}

class DashboardPage extends StatefulWidget {
  const DashboardPage({super.key});
  @override
  State<DashboardPage> createState() => _DashboardPageState();
}

class _DashboardPageState extends State<DashboardPage> {
  late Future<Map<String, dynamic>> _overview;

  Future<Map<String, dynamic>> _safe(String method) async {
    try { return await callNative(method); } catch (error) {
      return {'_error': error.toString().replaceFirst('Exception: ', '')};
    }
  }

  Future<Map<String, dynamic>> _loadOverview() async {
    final values = await Future.wait([
      _safe('getSecurityCapabilities'),
      _safe('getFirewallStatus'),
      _safe('getDownloadMonitoringStatus'),
      _safe('getStorageAccessStatus'),
      _safe('getNotificationMonitorStatus'),
      _safe('getStartupDiagnostics'),
      _safe('getYaraDatabaseStatus'),
      _safe('getRuntimeAccessStatus'),
      _safe('getPublicIntelStatus'),
    ]);
    return {'security': values[0], 'firewall': values[1], 'downloads': values[2],
      'storage': values[3], 'notifications': values[4], 'startup': values[5],
      'yara': values[6], 'runtime': values[7], 'publicIntel': values[8]};
  }

  @override
  void initState() {
    super.initState();
    _overview = _loadOverview();
  }

  void _refresh() => setState(() => _overview = _loadOverview());

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(
      backgroundColor: bg,
      title: const Row(children: [
        IkarBrandMark(size: 28), SizedBox(width: 10),
        Text('IKAR', style: TextStyle(fontWeight: FontWeight.w900, letterSpacing: 2)),
        SizedBox(width: 8),
        Text('ASSISTANT', style: TextStyle(color: muted, fontSize: 11, letterSpacing: 1.2)),
      ]),
      actions: [
        IconButton(tooltip: 'Actualiser l’état', onPressed: _refresh, icon: const Icon(Icons.refresh)),
        IconButton(
          tooltip: 'Diagnostic',
          onPressed: () => Navigator.push(context, MaterialPageRoute(builder: (_) => const DiagnosticPage())),
          icon: const Icon(Icons.monitor_heart_outlined),
        ),
      ],
    ),
    body: SafeArea(child: RefreshIndicator(
      onRefresh: () async => _refresh(),
      child: CustomScrollView(slivers: [
        SliverPadding(padding: const EdgeInsets.fromLTRB(16, 12, 16, 8), sliver: SliverToBoxAdapter(
          child: FutureBuilder<Map<String, dynamic>>(
            future: _overview,
            builder: (context, snapshot) {
              final data = snapshot.data;
              final security = data?['security'] as Map<String, dynamic>? ?? {};
              final firewall = data?['firewall'] as Map<String, dynamic>? ?? {};
              final downloads = data?['downloads'] as Map<String, dynamic>? ?? {};
              final storage = data?['storage'] as Map<String, dynamic>? ?? {};
              final notifications = data?['notifications'] as Map<String, dynamic>? ?? {};
              final startup = data?['startup'] as Map<String, dynamic>? ?? {};
              final yara = data?['yara'] as Map<String, dynamic>? ?? {};
              final publicIntel = data?['publicIntel'] as Map<String, dynamic>? ?? {};
              final issues = <String>[];
              if (firewall['dnsFirewallRunning'] != true) issues.add('Pare-feu désactivé');
              if (downloads['enabled'] != true) issues.add('Surveillance des téléchargements inactive');
              if (notifications['accessEnabled'] != true) issues.add('Accès notifications désactivé');
              if (storage['allFilesAccessGranted'] != true && storage['treeUriGranted'] != true) issues.add('Accès stockage limité');
              if (security['antivirusScheduled'] != true) issues.add('Analyses antivirus non programmées');
              if (yara['installed'] != true) issues.add('Base YARA Forge Full non installée ou non validée');
              if (((publicIntel['hashCount'] as num?)?.toInt() ?? 0) == 0) issues.add('Catalogue public en attente de synchronisation');
              final startupErrors = (startup['bootFailureCount'] as num?)?.toInt() ?? 0;
              if (startupErrors > 0) issues.add('$startupErrors erreur(s) au démarrage');
              final failed = data == null || data.values.any((v) => v is Map && v.containsKey('_error'));
              final healthy = !failed && startupErrors == 0;
              final headline = snapshot.connectionState == ConnectionState.waiting
                ? 'Vérification de la sécurité…'
                : failed ? 'État partiellement indisponible'
                : healthy && issues.isEmpty ? 'IKAR fonctionne correctement'
                : healthy ? 'IKAR fonctionne — protections à vérifier'
                : 'État de santé à vérifier';
              return Container(
                padding: const EdgeInsets.all(18),
                decoration: BoxDecoration(
                  borderRadius: BorderRadius.circular(22),
                  gradient: const LinearGradient(colors: [Color(0xFF183D27), Color(0xFF102018)]),
                  border: Border.all(color: const Color(0xFF2C6942)),
                ),
                child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                  const Text('CENTRE DE SÉCURITÉ', style: TextStyle(color: green, fontSize: 11, letterSpacing: 1.5, fontWeight: FontWeight.bold)),
                  const SizedBox(height: 10),
                  Row(children: [
                    Icon(failed ? Icons.warning_amber_rounded : issues.isEmpty ? Icons.verified_user : Icons.health_and_safety_outlined,
                      color: failed ? Colors.orangeAccent : green, size: 25),
                    const SizedBox(width: 9),
                    Expanded(child: Text(headline, style: const TextStyle(fontSize: 19, fontWeight: FontWeight.w800))),
                  ]),
                  const SizedBox(height: 10),
                  if (snapshot.connectionState == ConnectionState.waiting)
                    const LinearProgressIndicator(minHeight: 3),
                  if (snapshot.connectionState != ConnectionState.waiting) ...[
                    Text(issues.isEmpty ? 'Aucune protection désactivée détectée parmi les états vérifiés.'
                      : issues.join(' · '), style: const TextStyle(color: Color(0xFFC2D3C7), height: 1.4)),
                    const SizedBox(height: 12),
                    Wrap(spacing: 8, runSpacing: 8, children: [
                      _statusChip('Antivirus planifié', security['antivirusScheduled'] == true),
                      _statusChip('YARA Forge Full', yara['installed'] == true),
                      _statusChip('Empreintes publiques', ((publicIntel['hashCount'] as num?)?.toInt() ?? 0) > 0),
                      _statusChip('Pare-feu', firewall['dnsFirewallRunning'] == true),
                      _statusChip('Téléchargements', downloads['enabled'] == true),
                      _statusChip('Notifications', notifications['accessEnabled'] == true),
                      _statusChip('Stockage', storage['allFilesAccessGranted'] == true || storage['treeUriGranted'] == true),
                    ]),
                    if (failed) const Padding(
                      padding: EdgeInsets.only(top: 8),
                      child: Text('Certaines informations Android n’ont pas pu être lues. Ouvre Diagnostic pour le détail.',
                        style: TextStyle(color: Color(0xFFFFCC80), fontSize: 11)),
                    ),
                  ],
                ]),
              );
            },
          ),
        )),
        SliverPadding(padding: const EdgeInsets.fromLTRB(16, 14, 16, 8), sliver: SliverToBoxAdapter(
          child: Row(mainAxisAlignment: MainAxisAlignment.spaceBetween, children: [
            const Text('Modules de protection', style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold)),
            Text('${modules.length} modules', style: const TextStyle(color: muted, fontSize: 12)),
          ]),
        )),
        SliverPadding(padding: const EdgeInsets.fromLTRB(16, 4, 16, 24), sliver: SliverGrid(
          delegate: SliverChildBuilderDelegate((context, index) {
            final module = modules[index];
            return ModuleCard(module: module, onTap: () => Navigator.push(
              context,
              MaterialPageRoute(builder: (_) => module.title == 'Assistant IA'
                ? const AssistantChatPage()
                : ModulePage(module: module)),
            ));
          }, childCount: modules.length),
          gridDelegate: const SliverGridDelegateWithFixedCrossAxisCount(
            crossAxisCount: 2, crossAxisSpacing: 12, mainAxisSpacing: 12, childAspectRatio: 0.88,
          ),
        )),
      ]),
    )),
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
        if (index == 1) {
          Navigator.push(context, MaterialPageRoute(builder: (_) => const AssistantChatPage()));
        } else if (index == 2) {
          Navigator.push(context, MaterialPageRoute(builder: (_) => const SecurityHistoryPage()));
        } else if (index == 3) {
          Navigator.push(context, MaterialPageRoute(builder: (_) => const ProtectionSettingsPage()));
        }
      },
    ),
  );

  Widget _statusChip(String label, bool active) => Container(
    padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 6),
    decoration: BoxDecoration(
      color: active ? green.withValues(alpha: 0.13) : Colors.orange.withValues(alpha: 0.12),
      borderRadius: BorderRadius.circular(20),
      border: Border.all(color: active ? green.withValues(alpha: 0.45) : Colors.orangeAccent.withValues(alpha: 0.5)),
    ),
    child: Text('$label : ${active ? 'ACTIF' : 'INACTIF'}',
      style: TextStyle(color: active ? green : Colors.orangeAccent, fontSize: 10, fontWeight: FontWeight.bold)),
  );
}

class IkarBrandMark extends StatelessWidget {
  const IkarBrandMark({super.key, this.size = 32});
  final double size;
  @override
  Widget build(BuildContext context) => SizedBox(
    width: size, height: size,
    child: Stack(alignment: Alignment.center, children: [
      Icon(Icons.shield, color: green, size: size),
      Icon(Icons.bolt, color: bg, size: size * 0.48),
    ]),
  );
}

class ModuleCard extends StatelessWidget {
  const ModuleCard({super.key, required this.module, required this.onTap});
  final SecurityModule module;
  final VoidCallback onTap;
  @override
  Widget build(BuildContext context) => Card(
    color: panel, elevation: 0,
    shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(18), side: const BorderSide(color: Color(0xFF26352B))),
    child: InkWell(
      borderRadius: BorderRadius.circular(18), onTap: onTap,
      child: Padding(padding: const EdgeInsets.all(14), child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        mainAxisAlignment: MainAxisAlignment.start,
        children: [
          Icon(module.icon, color: green, size: 27),
          const SizedBox(height: 12),
          Text(module.title, maxLines: 1, overflow: TextOverflow.ellipsis,
            style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 14)),
          const SizedBox(height: 5),
          Expanded(child: Text(module.description, maxLines: 3, overflow: TextOverflow.ellipsis,
            style: const TextStyle(color: muted, fontSize: 11, height: 1.3))),
          const SizedBox(height: 7),
          Text(module.status.toUpperCase(), maxLines: 2, overflow: TextOverflow.ellipsis,
            style: const TextStyle(color: green, fontSize: 9, fontWeight: FontWeight.w800)),
        ],
      )),
    ),
  );
}

class ModulePage extends StatefulWidget {
  const ModulePage({super.key, required this.module});
  final SecurityModule module;
  @override
  State<ModulePage> createState() => _ModulePageState();
}

class _ModulePageState extends State<ModulePage> {
  bool busy = false;
  String? message;
  Map<String, dynamic>? scanReport;
  Map<String, dynamic>? firewall;
  Map<String, dynamic>? firewallDashboard;
  List<Map<String, dynamic>> backups = [];
  List<Map<String, dynamic>> firewallRules = [];
  List<Map<String, dynamic>> firewallApps = [];
  Map<String, dynamic>? installedAppScanStatus;
  Map<String, dynamic>? notificationStatus;
  Map<String, dynamic>? downloadStatus;
  Map<String, dynamic>? storageStatus;
  final TextEditingController blockedHostController = TextEditingController();
  List<String> blockedHosts = [];
  Map<String, dynamic>? webReputation;

  @override
  void initState() {
    super.initState();
    if (widget.module.title == 'Quarantaine') _loadBackups();
    if (widget.module.title == 'Pare-feu') _loadFirewall();
    if (widget.module.title == 'Web Shield') _loadBlockedHosts();
    if (widget.module.title == 'Antivirus local') { _loadInstalledAppScanStatus(); _loadDownloadStatus(); }
    if (widget.module.title == 'Notifications') _loadNotificationStatus();
    if (widget.module.title == 'Téléchargements') _loadDownloadStatus();
    if (widget.module.title == 'Stockage') _loadStorageStatus();
  }

  Future<void> _run(Future<void> Function() action) async {
    setState(() { busy = true; message = null; });
    try { await action(); }
    catch (error) { if (mounted) setState(() => message = error.toString().replaceFirst('Exception: ', '')); }
    finally { if (mounted) setState(() => busy = false); }
  }

  Future<void> _loadNotificationStatus() async {
    try {
      final result = await callNative('getNotificationMonitorStatus');
      if (mounted) setState(() => notificationStatus = result);
    } catch (error) {
      if (mounted) setState(() => message = error.toString());
    }
  }

  Future<void> _loadDownloadStatus() async {
    try {
      final result = await callNative('getDownloadMonitoringStatus');
      if (mounted) setState(() => downloadStatus = result);
    } catch (error) {
      if (mounted) setState(() => message = error.toString());
    }
  }

  Future<void> _loadStorageStatus() async {
    try {
      final result = await callNative('getStorageAccessStatus');
      if (mounted) setState(() => storageStatus = result);
    } catch (error) {
      if (mounted) setState(() => message = error.toString());
    }
  }

  Future<void> _loadInstalledAppScanStatus() async {
    try {
      final result = await callNative('getInstalledAppScanStatus');
      if (mounted) setState(() => installedAppScanStatus = result);
    } catch (error) {
      if (mounted) setState(() => message = error.toString());
    }
  }

  Future<void> _loadBlockedHosts() async {
    try {
      final results = await Future.wait([
        callNative('getBlockedHosts'),
        callNative('getWebReputationStatus'),
      ]);
      if (mounted) setState(() {
        blockedHosts = (results[0]['hosts'] as List? ?? const []).map((e) => e.toString()).toList();
        webReputation = results[1];
      });
    } catch (error) {
      if (mounted) setState(() => message = error.toString());
    }
  }

  Future<void> _updateWebReputation() => _run(() async {
    final result = await callNative('updateWebReputationNow');
    await _loadBlockedHosts();
    if (mounted) setState(() => message =
      result['message']?.toString() ?? 'Mise à jour de la réputation Web planifiée.');
  });

  Future<void> _addBlockedHost() => _run(() async {
    final host = blockedHostController.text.trim();
    if (host.isEmpty) throw Exception('Saisis un domaine, par exemple example.com.');
    final result = await callNative('addBlockedHost', {'host': host});
    blockedHostController.clear();
    await _loadBlockedHosts();
    if (mounted) setState(() => message = result['message']?.toString() ?? 'Domaine ajouté au blocage local.');
  });

  Future<void> _removeBlockedHost(String host) => _run(() async {
    final result = await callNative('removeBlockedHost', {'host': host});
    await _loadBlockedHosts();
    if (mounted) setState(() => message = result['message']?.toString() ?? 'Domaine retiré du blocage local.');
  });

  @override
  void dispose() {
    blockedHostController.dispose();
    super.dispose();
  }

  Future<void> _scanInstalledApps() => _run(() async {
    final result = await callNative('scanInstalledAppsNow');
    await _loadInstalledAppScanStatus();
    if (mounted) setState(() => message = result['message']?.toString() ?? 'Analyse en arrière-plan planifiée.');
  });

  Future<void> _smartScan() => _run(() async {
    final result = await callNative('smartScanNow');
    await Future.wait([_loadInstalledAppScanStatus(), _loadDownloadStatus()]);
    if (mounted) setState(() => message = result['message']?.toString() ?? 'Smart Scan programmé.');
  });

  Future<void> _scan() => _run(() async {
    final result = await callNative('scanSelectedFile');
    if (!mounted) return;
    setState(() { scanReport = result; message = 'Analyse terminée. Le résultat décrit uniquement le fichier sélectionné.'; });
  });

  Future<void> _backup() => _run(() async {
    final result = await callNative('backupSelectedFile');
    if (!mounted) return;
    setState(() => message = 'Copie chiffrée créée : ${result['name']} (${result['sizeBytes']} octets). Le fichier original est conservé.');
    await _loadBackups();
  });

  Future<void> _loadBackups() async {
    try {
      final result = await callNative('listQuarantine');
      if (!mounted) return;
      setState(() => backups = (result['items'] as List? ?? const []).map((e) => Map<String, dynamic>.from(e as Map)).toList());
    } catch (error) { if (mounted) setState(() => message = error.toString()); }
  }

  Future<void> _restore(String id) => _run(() async {
    await callNative('restoreBackup', {'id': id});
    if (!mounted) return;
    setState(() => message = 'Fichier restauré dans un nouveau document. L’original n’a pas été écrasé.');
    await _loadBackups();
  });

  Future<void> _deleteBackup(String id) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: const Text('Supprimer la copie protégée ?'),
        content: const Text('Cette action supprime définitivement la sauvegarde chiffrée du coffre IKAR. Le fichier original n’est pas modifié.'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(dialogContext, false), child: const Text('Annuler')),
          TextButton(onPressed: () => Navigator.pop(dialogContext, true), child: const Text('Supprimer')),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;
    await _run(() async {
      await callNative('deleteQuarantineBackup', {'id': id});
      if (!mounted) return;
      setState(() => message = 'Copie chiffrée supprimée. Le fichier original est conservé.');
      await _loadBackups();
    });
  }

  Future<void> _loadFirewall() async {
    try {
      final result = await callNative('getFirewallDashboard');
      final rulesResult = await callNative('getFirewallRules');
      final appsResult = await callNative('getFirewallApps');
      if (!mounted) return;
      setState(() {
        firewallDashboard = result;
        firewall = Map<String, dynamic>.from(result['status'] as Map? ?? {});
        firewallRules = (rulesResult['rules'] as List? ?? const [])
            .map((e) => Map<String, dynamic>.from(e as Map)).toList();
        firewallApps = (appsResult['apps'] as List? ?? appsResult['data'] as List? ?? const [])
            .map((e) => Map<String, dynamic>.from(e as Map)).toList();
      });
    } catch (error) { if (mounted) setState(() => message = error.toString()); }
  }

  String _formatBytes(dynamic raw) {
    final bytes = (raw as num?)?.toDouble() ?? 0;
    if (bytes < 1024) return '${bytes.toStringAsFixed(0)} o';
    if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(1)} Ko';
    if (bytes < 1024 * 1024 * 1024) return '${(bytes / (1024 * 1024)).toStringAsFixed(1)} Mo';
    return '${(bytes / (1024 * 1024 * 1024)).toStringAsFixed(2)} Go';
  }

  String _listText(dynamic raw, String emptyLabel) {
    final items = raw as List? ?? const [];
    return items.isEmpty ? emptyLabel : items.join(' · ');
  }

  Future<void> _firewall(bool start) => _run(() async {
    final result = await callNative(start ? 'startFirewall' : 'stopFirewall');
    if (!mounted) return;
    setState(() {
      firewall = result;
      message = result['dnsFirewallRunning'] == true
        ? 'Pare-feu réseau confirmé actif : ${result['mode'] ?? 'mode inconnu'}.'
        : start ? 'Le service n’a pas confirmé son démarrage : ${result['lastError'] ?? 'consulte le diagnostic Android'}.'
        : 'Pare-feu arrêté.';
    });
    await _loadFirewall();
  });

  Future<void> _addFirewallRule() async {
    final targetController = TextEditingController();
    final portController = TextEditingController();
    final reasonController = TextEditingController();
    String targetType = 'packageName';
    String? selectedPackage = firewallApps.isNotEmpty
        ? firewallApps.first['packageName']?.toString()
        : null;
    String action = 'BLOCK';
    String protocol = 'ANY';
    final draft = await showDialog<Map<String, String>>(
      context: context,
      builder: (dialogContext) => StatefulBuilder(
        builder: (context, setDialogState) => AlertDialog(
          title: const Text('Nouvelle règle réseau'),
          content: SingleChildScrollView(child: Column(mainAxisSize: MainAxisSize.min, children: [
            DropdownButtonFormField<String>(
              initialValue: targetType,
              decoration: const InputDecoration(labelText: 'Cible'),
              items: const [
                DropdownMenuItem(value: 'packageName', child: Text('Application installée')),
                DropdownMenuItem(value: 'domain', child: Text('Domaine')),
                DropdownMenuItem(value: 'ipOrCidr', child: Text('Adresse IP / réseau CIDR')),
              ],
              onChanged: (value) => setDialogState(() => targetType = value ?? 'packageName'),
            ),
            if (targetType == 'packageName')
              if (firewallApps.isEmpty)
                const Padding(
                  padding: EdgeInsets.symmetric(vertical: 12),
                  child: Text('Liste des applications indisponible. Actualise le pare-feu puis réessaie.'),
                )
              else
                DropdownButtonFormField<String>(
                  initialValue: selectedPackage,
                  isExpanded: true,
                  decoration: const InputDecoration(labelText: 'Application'),
                  items: firewallApps.map((app) {
                    final packageName = app['packageName']?.toString() ?? '';
                    final label = app['label']?.toString() ?? packageName;
                    return DropdownMenuItem<String>(
                      value: packageName,
                      child: Text('$label · $packageName', overflow: TextOverflow.ellipsis),
                    );
                  }).toList(),
                  onChanged: (value) => setDialogState(() => selectedPackage = value),
                )
            else
              TextField(controller: targetController, decoration: InputDecoration(
                labelText: targetType == 'domain'
                    ? 'exemple.com'
                    : '192.0.2.10 ou 192.0.2.0/24',
              )),
            TextField(
              controller: portController,
              keyboardType: TextInputType.number,
              inputFormatters: [FilteringTextInputFormatter.digitsOnly],
              decoration: const InputDecoration(labelText: 'Port de destination (facultatif, 1–65535)'),
            ),
            DropdownButtonFormField<String>(
              initialValue: action,
              decoration: const InputDecoration(labelText: 'Décision'),
              items: const [
                DropdownMenuItem(value: 'BLOCK', child: Text('Bloquer')),
                DropdownMenuItem(value: 'ALLOW', child: Text('Autoriser')),
                DropdownMenuItem(value: 'LOG_ONLY', child: Text('Surveiller seulement')),
              ],
              onChanged: (value) => setDialogState(() => action = value ?? 'BLOCK'),
            ),
            DropdownButtonFormField<String>(
              initialValue: protocol,
              decoration: const InputDecoration(labelText: 'Protocole'),
              items: const [
                DropdownMenuItem(value: 'ANY', child: Text('TCP + UDP')),
                DropdownMenuItem(value: 'TCP', child: Text('TCP')),
                DropdownMenuItem(value: 'UDP', child: Text('UDP')),
              ],
              onChanged: (value) => setDialogState(() => protocol = value ?? 'ANY'),
            ),
            TextField(controller: reasonController, decoration: const InputDecoration(labelText: 'Motif (facultatif)')),
          ])),
          actions: [
            TextButton(onPressed: () => Navigator.pop(dialogContext), child: const Text('Annuler')),
            FilledButton(
              onPressed: () {
                final target = targetType == 'packageName'
                    ? (selectedPackage ?? '')
                    : targetController.text.trim();
                if (target.isEmpty) return;
                final portText = portController.text.trim();
                final port = portText.isEmpty ? null : int.tryParse(portText);
                if (portText.isNotEmpty && (port == null || port < 1 || port > 65535)) return;
                Navigator.pop(dialogContext, {
                  'targetType': targetType,
                  'target': target,
                  'port': portText,
                  'action': action, 'protocol': protocol, 'reason': reasonController.text.trim(),
                });
              },
              child: const Text('Enregistrer'),
            ),
          ],
        ),
      ),
    );
    if (draft == null) {
      targetController.dispose();
      portController.dispose();
      reasonController.dispose();
      return;
    }
    await _run(() async {
      final rule = <String, dynamic>{
        'id': 'user-${DateTime.now().microsecondsSinceEpoch}',
        'action': draft['action'],
        'protocol': draft['protocol'],
        'reason': draft['reason'],
        if ((draft['port'] ?? '').isNotEmpty) 'port': int.parse(draft['port']!),
        draft['targetType']!: draft['target'],
      };
      await callNative('saveFirewallRule', {'rule': rule});
      await _loadFirewall();
      if (mounted) setState(() => message = 'Règle enregistrée localement et publiée au moteur de politique.');
    });
    targetController.dispose();
    portController.dispose();
    reasonController.dispose();
  }

  Future<void> _toggleFirewallRule(Map<String, dynamic> rule, bool enabled) => _run(() async {
    final updated = <String, dynamic>{
      'id': rule['id'],
      'action': rule['action'],
      'enabled': enabled,
      'protocol': rule['protocol'] ?? 'ANY',
      'reason': rule['reason'] ?? '',
      if (rule['appUid'] is num) 'appUid': (rule['appUid'] as num).toInt(),
      if (rule['packageName'] != null) 'packageName': rule['packageName'],
      if (rule['domain'] != null) 'domain': rule['domain'],
      if (rule['ipOrCidr'] != null) 'ipOrCidr': rule['ipOrCidr'],
      if (rule['port'] is num) 'port': (rule['port'] as num).toInt(),
      if (rule['priority'] is num) 'priority': (rule['priority'] as num).toInt(),
      if (rule['expiresAtEpochMillis'] is num)
        'expiresAtEpochMillis': (rule['expiresAtEpochMillis'] as num).toInt(),
    };
    await callNative('saveFirewallRule', {'rule': updated});
    await _loadFirewall();
    if (mounted) {
      setState(() => message = enabled
          ? 'Règle activée et publiée au moteur.'
          : 'Règle désactivée et retirée de la politique active.');
    }
  });

  Future<void> _removeFirewallRule(String id) => _run(() async {
    await callNative('removeFirewallRule', {'id': id});
    await _loadFirewall();
    if (mounted) setState(() => message = 'Règle supprimée.');
  });

  TableRow _firewallTableRow(String left, String right, {bool header = false}) => TableRow(
    decoration: BoxDecoration(color: header ? const Color(0xFF183D27) : Colors.transparent),
    children: [
      Padding(padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 8),
        child: Text(left, style: TextStyle(color: header ? green : muted, fontWeight: header ? FontWeight.bold : FontWeight.normal))),
      Padding(padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 8),
        child: Text(right, textAlign: TextAlign.end, style: TextStyle(fontWeight: FontWeight.w700, color: header ? green : null))),
    ],
  );

  Widget _action(String label, IconData icon, VoidCallback? onPressed) => SizedBox(
    width: double.infinity,
    child: FilledButton.icon(
      onPressed: busy ? null : onPressed,
      icon: Icon(icon), label: Text(label),
    ),
  );

  Widget _notice(String text) => Padding(
    padding: const EdgeInsets.only(top: 12),
    child: Text(text, style: const TextStyle(color: muted, height: 1.45)),
  );

  @override
  Widget build(BuildContext context) {
    final title = widget.module.title;
    return Scaffold(
      appBar: AppBar(title: Text(title)),
      body: ListView(padding: const EdgeInsets.all(20), children: [
        Icon(widget.module.icon, color: green, size: 44),
        const SizedBox(height: 14),
        Text(widget.module.description, style: const TextStyle(fontSize: 19, fontWeight: FontWeight.w700)),
        const SizedBox(height: 10),
        if (busy) const LinearProgressIndicator(),
        if (message != null) Card(color: panel, child: Padding(
          padding: const EdgeInsets.all(12),
          child: Text(message!, style: const TextStyle(height: 1.4)),
        )),
        if (title == 'Antivirus local') ...[
          _notice('IKAR analyse le fichier choisi et peut aussi examiner en arrière-plan les APK installés. Les analyses périodiques sont planifiées par Android; leur exécution peut être retardée par les restrictions de batterie du fabricant. La notification de fin confirme chaque analyse réellement exécutée. Les résultats heuristiques ou YARA doivent être vérifiés.'),
          _action('Lancer Smart Scan (applications + stockage autorisé)', Icons.security, _smartScan),
          if (downloadStatus != null) ...[
            _detail('Périmètre stockage', downloadStatus!['scope']?.toString() ?? 'Aucun accès autorisé'),
            _detail('Dernier contrôle du stockage', downloadStatus!['lastCompletedAt'] is num && (downloadStatus!['lastCompletedAt'] as num) > 0
                ? DateTime.fromMillisecondsSinceEpoch((downloadStatus!['lastCompletedAt'] as num).toInt()).toLocal().toString()
                : 'Pas encore exécuté'),
            _detail('Fichiers analysés', '${downloadStatus!['lastScannedCount'] ?? 0}'),
            _detail('Fichiers signalés', '${downloadStatus!['lastFlaggedCount'] ?? 0}'),
            _detail('Fichiers non vérifiés', '${downloadStatus!['lastUnscannedCount'] ?? 0}'),
          ],
          const SizedBox(height: 14),
          _action('Autoriser les notifications IKAR', Icons.notifications_active_outlined, () => _run(() async {
            final permission = await callNative('requestPostNotificationsPermission');
            if (mounted) {
              setState(() => message = permission['granted'] == true
                ? 'Les notifications IKAR sont autorisées.'
                : 'Autorisation demandée. Accepte la fenêtre Android pour recevoir les rapports de scan.');
            }
          })),
          _action('Analyser les applications installées', Icons.apps, _scanInstalledApps),
          if (installedAppScanStatus != null) ...[
            _detail('Dernière analyse', (installedAppScanStatus!['lastScanAt'] as num? ?? 0) > 0
                ? DateTime.fromMillisecondsSinceEpoch((installedAppScanStatus!['lastScanAt'] as num).toInt()).toLocal().toString()
                : 'Pas encore exécutée'),
            _detail('Applications / APK examinés', '${installedAppScanStatus!['packagesScanned'] ?? 0} / ${installedAppScanStatus!['apkFilesScanned'] ?? 0}'),
            _detail('Signalements', '${installedAppScanStatus!['detections'] ?? 0}'),
            _detail('Non analysés', '${installedAppScanStatus!['unscanned'] ?? 0}'),
            _detail('Analyse partielle (moteur de secours)', '${installedAppScanStatus!['partial'] ?? 0}'),
            _notice('Périmètre : ${installedAppScanStatus!['scope'] ?? 'inconnu'}'),
            if ((installedAppScanStatus!['detectionDetails'] as List? ?? const []).isNotEmpty) ...[
              const SizedBox(height: 12),
              const Text('ÉLÉMENTS SIGNALÉS', style: TextStyle(color: Colors.redAccent, fontWeight: FontWeight.bold)),
              ...((installedAppScanStatus!['detectionDetails'] as List).map((item) => _notice('• $item'))),
            ],
            if ((installedAppScanStatus!['unscannedDetails'] as List? ?? const []).isNotEmpty) ...[
              const SizedBox(height: 12),
              const Text('ÉLÉMENTS NON ANALYSÉS', style: TextStyle(color: Colors.orangeAccent, fontWeight: FontWeight.bold)),
              ...((installedAppScanStatus!['unscannedDetails'] as List).map((item) => _notice('• $item'))),
            ],
            if ((installedAppScanStatus!['partialDetails'] as List? ?? const []).isNotEmpty) ...[
              const SizedBox(height: 12),
              const Text('ANALYSES PARTIELLES', style: TextStyle(color: Colors.orangeAccent, fontWeight: FontWeight.bold)),
              ...((installedAppScanStatus!['partialDetails'] as List).map((item) => _notice('• $item'))),
            ],
            TextButton.icon(
              onPressed: busy ? null : _loadInstalledAppScanStatus,
              icon: const Icon(Icons.refresh),
              label: const Text('Actualiser le rapport antivirus'),
            ),
            _notice('${installedAppScanStatus!['schedule'] ?? ''}'),
          ],
          const SizedBox(height: 18),
          _action('Analyser un fichier choisi', Icons.search, _scan),
          if (scanReport != null) ...[
            const SizedBox(height: 18),
            const Text('RAPPORT D’ANALYSE', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
            _detail('Fichier', '${scanReport!['fileName']}'),
            _detail('Verdict', '${scanReport!['verdict']}'),
            _detail('SHA-256', '${scanReport!['sha256']}'),
            _detail('Taille', '${scanReport!['sizeBytes']} octets'),
            _detail('Moteurs', (scanReport!['engines'] as List? ?? []).join(', ')),
            const SizedBox(height: 8),
            ...((scanReport!['indicators'] as List? ?? []).map((e) => _notice('• $e'))),
          ],
        ] else if (title == 'Téléchargements') ...[
          _notice('Choisis le dossier Téléchargements dans le sélecteur Android. IKAR analysera les fichiers autorisés en arrière-plan, après leur téléchargement. Ce n’est pas un blocage avant téléchargement.'),
          _detail('Accès persistant au dossier', downloadStatus?['folderAuthorized'] == true ? 'Autorisé' : 'Non autorisé'),
          _detail('Surveillance programmée', downloadStatus?['enabled'] == true ? 'Activée' : 'En attente du choix du dossier'),
          _detail('Mode dossier', 'SAF Android — accès persistant au dossier choisi'),
          _detail('Accès étendu à tous les fichiers partagés', storageStatus?['allFilesAccessGranted'] == true ? 'Accordé' : 'À autoriser dans Android'),
          _detail('Périmètre', 'Stockage partagé lisible par IKAR ; dossiers privés des autres applications exclus'),
          if ((downloadStatus?['lastError'] as String? ?? '').isNotEmpty)
            _notice('Dernière erreur d’autorisation : ${downloadStatus!['lastError']}'),
          const SizedBox(height: 18),
          _action('Tester réellement la lecture du stockage', Icons.fact_check_outlined, () => _run(() async {
            final result = await callNative('diagnoseStorageAccess');
            await _loadDownloadStatus();
            if (mounted) setState(() => message = 'Test stockage : ${result['readable'] == true ? 'dossier accessible' : 'accès impossible'} · ${result['scope']} · ${result['childrenFound']} élément(s) · ${result['detail']}');
          })),
          _action('Activer l’accès étendu aux fichiers', Icons.folder_special_outlined, () => _run(() async {
            await native.invokeMethod('requestAllFilesAccess');
            if (mounted) setState(() => message = 'Dans Android, active « Autoriser la gestion de tous les fichiers » pour IKAR, puis reviens actualiser.');
          })),
          _action('Choisir / renouveler le dossier Téléchargements', Icons.folder_open, () => _run(() async {
            await native.invokeMethod('chooseDownloadFolder');
            if (mounted) setState(() => message = 'Sélectionne le dossier Téléchargements dans la fenêtre Android.');
            await _loadDownloadStatus();
          })),
          _action('Actualiser les autorisations de stockage', Icons.refresh, () async {
            await _loadDownloadStatus();
            await _loadStorageStatus();
          }),
          _notice('Avec l’accès étendu accordé, l’audit périodique IKAR peut parcourir le stockage partagé accessible. Android bloque toujours les données privées des autres applications et certaines zones Android/data ou Android/obb. Les tâches en arrière-plan peuvent être retardées par le système ou la gestion batterie Infinix.'),
        ] else if (title == 'Stockage') ...[
          _notice('IKAR ne peut lire que le stockage partagé explicitement autorisé par Android. Les données privées des autres applications restent protégées par Android. Le choix d’un dossier précis via SAF est préférable à l’accès global.'),
          _detail('Accès étendu à tous les fichiers', storageStatus?['allFilesAccessGranted'] == true ? 'Accordé' : 'Non accordé'),
          _detail('Dossier sélectionné', storageStatus?['treeUriGranted'] == true ? 'Autorisé' : 'Aucun dossier confirmé'),
          _detail('Périmètre', '${storageStatus?['scope'] ?? 'Stockage partagé accessible selon les autorisations'}'),
          ...(storageStatus?['limitations'] as List? ?? const []).map((item) => _notice('• $item')),
          const SizedBox(height: 14),
          _action('Tester réellement l’accès au stockage', Icons.fact_check_outlined, () => _run(() async {
            final result = await callNative('diagnoseStorageAccess');
            await _loadStorageStatus();
            if (mounted) setState(() => message = 'Test : ${result['readable'] == true ? 'lecture confirmée' : 'lecture impossible'} · ${result['scope'] ?? 'périmètre inconnu'} · ${result['childrenFound'] ?? 0} élément(s) · ${result['detail'] ?? ''}');
          })),
          _action('Demander l’accès étendu aux fichiers', Icons.folder_special_outlined, () => _run(() async {
            await native.invokeMethod('requestAllFilesAccess');
            if (mounted) setState(() => message = 'Vérifie l’autorisation Android pour IKAR, puis reviens actualiser.');
          })),
          _action('Choisir un dossier partagé avec Android', Icons.folder_open, () => _run(() async {
            await native.invokeMethod('chooseDownloadFolder');
            if (mounted) setState(() => message = 'Choisis le dossier voulu dans le sélecteur Android.');
          })),
          _action('Actualiser les autorisations', Icons.refresh, _loadStorageStatus),
        ] else if (title == 'Quarantaine') ...[
          _notice('Le coffre conserve des copies chiffrées AES-GCM dans l’espace privé IKAR. Il ne supprime pas automatiquement le fichier original. La restauration crée un nouveau fichier.'),
          const SizedBox(height: 14),
          _action('Créer une copie chiffrée d’un fichier', Icons.lock, _backup),
          const SizedBox(height: 20),
          const Text('COPIES PROTÉGÉES', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
          const SizedBox(height: 8),
          _action('Actualiser la liste', Icons.refresh, _loadBackups),
          if (backups.isEmpty) _notice('Aucune copie chiffrée trouvée dans le coffre.')
          else ...backups.map((item) => Card(color: panel, child: ListTile(
            title: Text('${item['name'] ?? 'Sauvegarde'}'),
            subtitle: Text(
              '${item['sizeBytes'] ?? item['storedBytes']} octets · SHA-256 ${(item['sha256'] as String? ?? '').length >= 12 ? (item['sha256'] as String).substring(0, 12) : item['sha256'] ?? 'indisponible'}…\\n${item['integrity'] ?? item['id']}',
            ),
            isThreeLine: true,
            trailing: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                IconButton(
                  tooltip: 'Restaurer et vérifier l’intégrité',
                  icon: const Icon(Icons.restore, color: green),
                  onPressed: busy ? null : () => _restore('${item['id']}'),
                ),
                IconButton(
                  tooltip: 'Supprimer la copie chiffrée',
                  icon: const Icon(Icons.delete_outline, color: Colors.redAccent),
                  onPressed: busy ? null : () => _deleteBackup('${item['id']}'),
                ),
              ],
            ),
          ))),
        ] else if (title == 'Pare-feu') ...[
          _notice('Le tableau distingue les flux originaux observés par le moteur natif et les statistiques Android par application. Les applications observées récemment ne sont pas nécessairement des connexions encore actives.'),
          const SizedBox(height: 16),
          _detail('État du pare-feu réseau', firewall?['dnsFirewallRunning'] == true ? 'Actif' : 'Arrêté'),
          _detail('Mode', '${firewall?['mode'] ?? 'Arrêté'}'),
          if ((firewall?['lastError'] as String? ?? '').isNotEmpty) _notice('Erreur : ${firewall?['lastError']}'),
          _detail('PolicyGate natif', firewallDashboard?['policyGateInstalled'] == true ? 'Installé' : 'Non installé'),
          _detail('Tunnel Hev', firewallDashboard?['hevTunnelRunning'] == true ? 'En fonctionnement' : 'Arrêté'),
          _notice('Les événements TCP/UDP ne sont enregistrés que lorsque le tunnel Hev fonctionne et que le PolicyGate est installé.'),
          _detail('Applications observées (5 min)', '${(firewallDashboard?['observedApplications'] as List? ?? const []).length}'),
          _detail('Flux réellement évalués par le moteur', '${firewallDashboard?['evaluatedFlowCount'] ?? 0}'),
          _detail('Flux avec application identifiée', '${firewallDashboard?['uidAttributionCoveragePercent'] ?? 0}%'),
          _detail('Flux avec UID inconnu', '${firewallDashboard?['unknownOwnerFlowCount'] ?? 0}'),
          const SizedBox(height: 12),
          const Text('RÉSUMÉ DES ACTIONS DU PARE-FEU', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
          Table(
            border: TableBorder.all(color: const Color(0xFF314438), borderRadius: BorderRadius.circular(8)),
            columnWidths: const {0: FlexColumnWidth(1.7), 1: FlexColumnWidth(1)},
            children: [
              _firewallTableRow('Contrôle', 'Résultat', header: true),
              _firewallTableRow('Flux évalués', '${firewallDashboard?['evaluatedFlowCount'] ?? 0}'),
              _firewallTableRow('Autorisés', '${firewallDashboard?['allowedFlowCount'] ?? 0}'),
              _firewallTableRow('Surveillés (sans blocage)', '${firewallDashboard?['loggedOnlyFlowCount'] ?? 0}'),
              _firewallTableRow('Bloqués', '${firewallDashboard?['blockedFlowCount'] ?? 0}'),
              _firewallTableRow('Attribution UID', '${firewallDashboard?['uidAttributionCoveragePercent'] ?? 0}%'),
              _firewallTableRow('DNS bloqués', '${firewall?['blockedCount'] ?? 0}'),
              _firewallTableRow('DNS autorisés', '${firewall?['allowedCount'] ?? 0}'),
              _firewallTableRow('Erreurs DNS', '${firewall?['errorCount'] ?? 0}'),
              _firewallTableRow('Requêtes DNS analysées', '${firewallDashboard?['dnsEvaluatedQueryCount'] ?? 0}'),
              _firewallTableRow('Requêtes DNS bloquées (historique)', '${firewallDashboard?['dnsBlockedQueryCount'] ?? 0}'),
            ],
          ),
          const SizedBox(height: 14),
          _detail('Connexions autorisées observées', '${firewallDashboard?['allowedFlowCount'] ?? 0}'),
          _detail('Connexions surveillées sans blocage', '${firewallDashboard?['loggedOnlyFlowCount'] ?? 0}'),
          _detail('Connexions bloquées observées', '${firewallDashboard?['blockedFlowCount'] ?? 0}'),
          _notice('Une couverture UID inférieure à 100 % signifie que certaines connexions sont évaluées avec la politique générale et non avec une règle propre à leur application.'),
          _detail('Données reçues (24 h)', firewallDashboard?['usageStatsAvailable'] == true ? _formatBytes(firewallDashboard?['receivedBytes']) : 'Autorisation requise'),
          _detail('Données envoyées (24 h)', firewallDashboard?['usageStatsAvailable'] == true ? _formatBytes(firewallDashboard?['sentBytes']) : 'Autorisation requise'),
          _detail('Domaines DNS bloqués', '${firewall?['blockedCount'] ?? 0}'),
          _detail('Requêtes DNS autorisées', '${firewall?['allowedCount'] ?? 0}'),
          _detail('Erreurs DNS', '${firewall?['errorCount'] ?? 0}'),
          _detail('Dernier domaine DNS', '${firewall?['lastDomain'] ?? 'Aucun'}'),
          const SizedBox(height: 12),
          _action('Démarrer le pare-feu réseau', Icons.play_arrow, () => _firewall(true)),
          const SizedBox(height: 8),
          _action('Arrêter le pare-feu', Icons.stop, () => _firewall(false)),
          TextButton.icon(onPressed: _loadFirewall, icon: const Icon(Icons.refresh), label: const Text('Actualiser le tableau de bord')),
          if (firewallDashboard?['usageStatsAvailable'] != true)
            _action('Autoriser les statistiques Android', Icons.query_stats, () => _run(() async {
              await callNative('openUsageAccessSettings');
              if (mounted) setState(() => message = 'Active l’accès aux données d’utilisation pour IKAR, puis actualise.');
            })),
          const SizedBox(height: 14),
          Row(children: [
            const Expanded(child: Text('RÈGLES PERSONNALISÉES', style: TextStyle(color: green, fontWeight: FontWeight.bold))),
            IconButton(onPressed: busy ? null : _addFirewallRule, icon: const Icon(Icons.add_circle, color: green), tooltip: 'Ajouter une règle'),
          ]),
          if (firewallRules.isEmpty)
            _notice('Aucune règle utilisateur enregistrée. Le comportement par défaut reste autoriser jusqu’à la configuration de règles. Les menaces confirmées gardent la priorité de blocage.')
          else
            ...firewallRules.map((rule) => Card(color: panel, child: ListTile(
              dense: true,
              title: Text('${rule['action']} · ${rule['packageName'] ?? rule['domain'] ?? rule['ipOrCidr'] ?? 'Cible inconnue'}'),
              subtitle: Text('${rule['enabled'] == false ? 'DÉSACTIVÉE' : 'ACTIVE'} · ${rule['protocol']} · Port ${rule['port'] ?? 'tous'} · ${rule['reason'] ?? ''}'),
              trailing: Row(mainAxisSize: MainAxisSize.min, children: [
                Switch(
                  value: rule['enabled'] != false,
                  onChanged: busy ? null : (enabled) => _toggleFirewallRule(rule, enabled),
                ),
                IconButton(
                  tooltip: 'Supprimer la règle',
                  icon: const Icon(Icons.delete_outline, color: Colors.redAccent),
                  onPressed: busy ? null : () => _removeFirewallRule('${rule['id']}'),
                ),
              ]),
            ))),
          const SizedBox(height: 14),
          const Text('APPLICATIONS OBSERVÉES RÉCEMMENT', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
          ...((firewallDashboard?['observedApplications'] as List? ?? const []).map((raw) {
            final item = Map<String, dynamic>.from(raw as Map);
            return Card(color: panel, child: ListTile(
              dense: true,
              title: Text('${item['name'] ?? 'Application non identifiée'}'),
              subtitle: Text('UID ${item['uid']} · ${(item['packages'] as List? ?? const []).join(', ')}'),
            ));
          })),
          const SizedBox(height: 12),
          const Text('ADRESSES IP CONTACTÉES', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
          _notice(_listText(firewallDashboard?['destinationIps'], 'Aucune IP observée par Hev pour le moment.')),
          const Text('PORTS DE DESTINATION', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
          _notice(_listText(firewallDashboard?['destinationPorts'], 'Aucun port observé pour le moment.')),
          const Text('DOMAINES IDENTIFIÉS', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
          _notice(_listText(firewallDashboard?['knownDomains'], 'Aucun domaine fiable corrélé pour le moment. Les IP partagées ou les DNS chiffrés peuvent rester sans nom.')),
          const Text('DNS CHIFFRÉ — INDICES OBSERVÉS', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
          ...((firewallDashboard?['encryptedDnsFlows'] as List? ?? const []).map((raw) {
            final item = Map<String, dynamic>.from(raw as Map);
            return _notice('${item['app']} · ${item['classification']} · ${item['destination']}:${item['port']}');
          })),
          const Text('MOTIFS DES BLOCAGES', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
          ...((firewallDashboard?['blockedReasons'] as List? ?? const []).map((e) => _notice('• $e'))),
          const SizedBox(height: 12),
          const Text('CONSOMMATION PAR APPLICATION (24 H)', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
          if (firewallDashboard?['usageStatsAvailable'] == true)
            SingleChildScrollView(
              scrollDirection: Axis.horizontal,
              child: DataTable(
                columnSpacing: 18,
                headingRowColor: WidgetStateProperty.all(const Color(0xFF183D27)),
                columns: const [
                  DataColumn(label: Text('Application')),
                  DataColumn(label: Text('Reçu')),
                  DataColumn(label: Text('Envoyé')),
                ],
                rows: ((firewallDashboard?['appUsage'] as List? ?? const []).take(20).map((raw) {
                  final item = Map<String, dynamic>.from(raw as Map);
                  return DataRow(cells: [
                    DataCell(SizedBox(width: 135, child: Text('${item['appName'] ?? 'Application'}', overflow: TextOverflow.ellipsis))),
                    DataCell(Text(_formatBytes(item['receivedBytes']))),
                    DataCell(Text(_formatBytes(item['sentBytes']))),
                  ]);
                })).toList(),
              ),
            )
          else
            _notice('Les volumes par application seront visibles après autorisation Android.'),
          const SizedBox(height: 12),
          const Text('HISTORIQUE DES CONNEXIONS', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
          ...((firewallDashboard?['history'] as List? ?? const []).take(30).map((raw) {
            final item = Map<String, dynamic>.from(raw as Map);
            final allowed = item['allowed'] == true;
            final time = DateTime.fromMillisecondsSinceEpoch((item['timestamp'] as num).toInt()).toLocal();
            return Card(color: panel, child: ListTile(
              dense: true,
              leading: Icon(allowed ? Icons.check_circle_outline : Icons.block, color: allowed ? green : Colors.redAccent),
              title: Text('${item['app']} · ${item['decision']}'),
              subtitle: Text('${item['protocol']} ${item['destinationAddress']}:${item['destinationPort']} · ${(item['destinationHost'] as String? ?? '').isNotEmpty ? item['destinationHost'] : 'Domaine inconnu'}\n${(item['encryptedDns'] as String? ?? '').isNotEmpty ? item['encryptedDns'] : ''}\n${(item['domainVisibility'] as String? ?? '').isNotEmpty ? item['domainVisibility'] : ''}\nMotif : ${item['reason']}\n${time.toString()}'),
              isThreeLine: true,
            ));
          })),
          ...((firewall?['limitations'] as List? ?? []).map((e) => _notice('• $e'))),
           const SizedBox(height: 14),
           const Text('HISTORIQUE DES REQUÊTES DNS', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
           _notice('Les décisions DNS affichent le domaine, la règle et le motif. DnsLibs ne fournit pas l’UID Android de chaque requête ; l’attribution par application reste consultable dans l’historique des flux Hev.'),
           ...((firewallDashboard?['dnsHistory'] as List? ?? const []).take(30).map((raw) {
             final item = Map<String, dynamic>.from(raw as Map);
             final blocked = item['blocked'] == true;
             final timestamp = (item['timestamp'] as num?)?.toInt() ?? 0;
             final time = timestamp > 0 ? DateTime.fromMillisecondsSinceEpoch(timestamp).toLocal() : null;
             return Card(color: panel, child: ListTile(
               dense: true,
               leading: Icon(blocked ? Icons.block : Icons.dns, color: blocked ? Colors.redAccent : green),
               title: Text("${item['domain']?.toString().isNotEmpty == true ? item['domain'] : 'Nom non disponible'} · ${item['decision'] ?? ''}"),
               subtitle: Text("${item['queryType'] ?? 'DNS'} · ${item['reason'] ?? ''}\\nCache : ${item['cacheHit'] == true ? 'oui' : 'non'} · DNSSEC : ${item['dnssec'] == true ? 'oui' : 'non'} · ${item['elapsedMillis'] ?? 0} ms\\n${time?.toString() ?? 'Heure inconnue'}"),
             ));
           })),
        ] else if (title == 'Web Shield') ...[
          _notice('MODE NAVIGATEUR : Safe Browsing Android et les règles locales protègent les pages ouvertes dans le navigateur IKAR. Chrome, Firefox et Opera sont couverts par le filtrage DNS global lorsque le VPN IKAR est effectivement actif.'),
          const SizedBox(height: 12),
          const Text('BASE DE RÉPUTATION WEB', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
          _detail('Domaines actifs', '${webReputation?['domainCount'] ?? 0}'),
          _detail('Sources validées', '${webReputation?['sourceCount'] ?? 0}'),
          _detail('Dernière mise à jour', ((webReputation?['lastUpdatedAt'] as num?)?.toInt() ?? 0) > 0
            ? DateTime.fromMillisecondsSinceEpoch((webReputation!['lastUpdatedAt'] as num).toInt()).toLocal().toString()
            : 'Aucune synchronisation'),
          _notice('${webReputation?['status'] ?? 'Base de réputation Web non synchronisée.'}\\n${webReputation?['updateStatus'] ?? 'Aucun résultat de synchronisation.'}'),
          ...((webReputation?['sources'] as List? ?? const []).map((raw) {
            final source = Map<String, dynamic>.from(raw as Map);
            return _detail('${source['name']} · ${source['category']}', '${source['count']} domaines · ${source['status']}');
          })),
          _action('Actualiser la base de réputation', Icons.sync, _updateWebReputation),
          const SizedBox(height: 12),
          const Text('DOMAINES À BLOQUER MANUELLEMENT', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
          const SizedBox(height: 8),
          TextField(
            controller: blockedHostController,
            textInputAction: TextInputAction.done,
            onSubmitted: (_) => _addBlockedHost(),
            decoration: InputDecoration(
              labelText: 'Nom de domaine',
              hintText: 'example.com',
              border: const OutlineInputBorder(),
              suffixIcon: IconButton(
                tooltip: 'Ajouter le domaine',
                onPressed: busy ? null : _addBlockedHost,
                icon: const Icon(Icons.add),
              ),
            ),
          ),
          if (blockedHosts.isEmpty)
            _notice('Aucun domaine personnalisé. Les domaines ajoutés seront bloqués dans le navigateur IKAR et par le tunnel réseau lorsqu’une correspondance DNS non chiffrée est disponible.'),
          ...blockedHosts.map((host) => Card(
            color: panel,
            child: ListTile(
              dense: true,
              title: Text(host),
              subtitle: const Text('Bloqué dans le navigateur IKAR et le filtrage réseau compatible'),
              trailing: IconButton(
                tooltip: 'Retirer de la liste',
                onPressed: busy ? null : () => _removeBlockedHost(host),
                icon: const Icon(Icons.delete_outline),
              ),
            ),
          )),
          const SizedBox(height: 10),
          _action('Ouvrir la navigation protégée (sans VPN)', Icons.open_in_browser, () => _run(() async {
            await callNative('openSafeBrowser');
          })),
          const SizedBox(height: 18),
          _notice('MODE 2 — PROTECTION GLOBALE : le tunnel local Hev + AdGuard DnsLibs achemine IPv4/IPv6 et filtre les requêtes DNS classiques UDP/TCP 53 avec la base de réputation locale. DoH/DoT/DoQ peuvent masquer les domaines ; les connexions HTTPS non vérifiables sont signalées. IKAR ne déchiffre pas TLS.'),
          const SizedBox(height: 10),
          _action('Activer la protection réseau globale', Icons.shield, () => _run(() async {
            final result = await callNative('startFirewall');
            if (!mounted) return;
            setState(() => message = result['dnsFirewallRunning'] == true
              ? 'Tunnel Hev et moteur DNS AdGuard confirmés actifs. Les limites DoH/DoT/HTTPS restent affichées.'
              : 'Le tunnel n’a pas confirmé son démarrage : ${result['lastError'] ?? 'vérifie l’autorisation et le diagnostic'}');
          })),
          const SizedBox(height: 8),
          _notice('Les deux modes sont indépendants. Le mode sans VPN ne modifie pas le trafic de Chrome ni celui des autres applications. Le mode global utilise le VPN Android local, pas un VPN commercial distant.'),
        ] else if (title == 'Confidentialité') ...[
          _notice('Le mode confidentialité bloque les pisteurs connus et les cookies tiers dans le navigateur IKAR. Il ne masque pas ton adresse IP et ne modifie pas les autres applications.'),
          const SizedBox(height: 18),
          _action('Ouvrir le navigateur IKAR', Icons.open_in_browser, () => _run(() async {
            await callNative('openSafeBrowser');
          })),
        ] else if (title == 'Notifications') ...[
          _notice('Après activation de l’autorisation « Accès aux notifications » dans Android, IKAR observe les événements publiés par les applications et conserve uniquement les métadonnées locales. Le texte et les codes de vérification ne sont jamais enregistrés.'),
          _detail('Autorisation Android', notificationStatus?['accessEnabled'] == true ? 'Accordée' : 'À activer'),
          _detail('Service connecté', notificationStatus?['listenerConnected'] == true ? 'Connecté' : 'En attente / déconnecté'),
          _detail('Notifications reçues ou mises à jour', '${notificationStatus?['notificationsSeen'] ?? 0}'),
          _detail('Notifications retirées', '${notificationStatus?['notificationsRemoved'] ?? 0}'),
          _detail('Notifications actuellement visibles', '${notificationStatus?['activeNotifications'] ?? 0}'),
          _detail('Événements sensibles repérés', '${notificationStatus?['sensitiveCount'] ?? 0}'),
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            title: const Text('Lire les notifications à voix haute'),
            subtitle: const Text('Lecture locale en français. Le contenu des alertes de banque et des codes de vérification reste masqué. Aucune notification n’est enregistrée ou envoyée.'),
            value: notificationStatus?['readNotificationsAloud'] == true,
            onChanged: (enabled) => _run(() async {
              final result = await callNative('setNotificationReadAloud', {'enabled': enabled});
              if (mounted) setState(() => notificationStatus = result);
            }),
          ),
          _action('Autoriser la lecture des notifications des applications', Icons.notifications_active, () => _run(() async {
            await callNative('openNotificationAccessSettings');
            if (mounted) setState(() => message = 'Dans Accès aux notifications, active IKAR. Cette autorisation permet de recevoir les événements et de lire leur contenu pour analyse locale.');
          })),
          _action('Autoriser les alertes émises par IKAR', Icons.notification_add_outlined, () => _run(() async {
            final result = await callNative('requestPostNotificationsPermission');
            if (mounted) setState(() => message = result['granted'] == true ? 'Les notifications IKAR sont déjà autorisées.' : 'Confirme l’autorisation de notifications dans la fenêtre Android.');
          })),
          _action('Actualiser les événements et autorisations', Icons.refresh, _loadNotificationStatus),
          _action('Effacer l’historique local', Icons.delete_outline, () => _run(() async {
            await callNative('clearNotificationMonitorHistory');
            await _loadNotificationStatus();
            if (mounted) setState(() => message = 'Historique local des notifications effacé.');
          })),
          const SizedBox(height: 8),
          const Text('DERNIERS ÉVÉNEMENTS (150 maximum)', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
          ...(notificationStatus?['history'] as List? ?? const []).take(30).map((raw) {
            final item = Map<String, dynamic>.from(raw as Map);
            final time = DateTime.fromMillisecondsSinceEpoch((item['timestamp'] as num?)?.toInt() ?? 0).toLocal();
            return Card(color: panel, child: ListTile(
              dense: true,
              leading: const Icon(Icons.notifications_outlined, color: green),
              title: Text('${item['appLabel'] ?? item['packageName'] ?? 'Application'}'),
              subtitle: Text('${item['eventType'] == 'removed' ? 'Notification retirée' : 'Notification reçue'} · ${item['classification'] ?? ''} · $time'),
            ));
          }),
        ] else ...[
          _notice('Ce module n’est pas encore connecté à un service opérationnel dans cette version. Il ne sera pas présenté comme actif.'),
        ],
      ]),
    );
  }

  Widget _detail(String label, String value) => Padding(
    padding: const EdgeInsets.symmetric(vertical: 6),
    child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Expanded(child: Text(label, style: const TextStyle(color: muted))),
      const SizedBox(width: 12),
      Expanded(child: Text(value, textAlign: TextAlign.end, style: const TextStyle(fontWeight: FontWeight.w600))),
    ]),
  );
}

class ProtectionSettingsPage extends StatefulWidget {
  const ProtectionSettingsPage({super.key});
  @override
  State<ProtectionSettingsPage> createState() => _ProtectionSettingsPageState();
}
class _ProtectionSettingsPageState extends State<ProtectionSettingsPage> {
  Map<String, dynamic> values = {'profile':'balanced','notifyCritical':true,'notifyHigh':true,'notifyModerate':true,'notifyInfo':false,'sound':true,'vibration':true,'announceByVoice':false,'scanFrequency':'daily'};
  bool loading=true, saving=false;
  @override
  void initState(){super.initState();_load();}
  Future<void> _load() async {
    try { final v=await callNative('getProtectionSettings'); if(mounted)setState(()=>values={...values,...v}); }
    catch(e) { if(mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content:Text('Réglages indisponibles : $e'))); }
    finally { if(mounted)setState(()=>loading=false); }
  }
  Future<void> _save(Map<String,dynamic> next) async {
    setState(()=>saving=true);
    try { final v=await callNative('saveProtectionSettings',{'settings':next}); if(mounted)setState(()=>values={...values,...v}); }
    catch(e){if(mounted)ScaffoldMessenger.of(context).showSnackBar(SnackBar(content:Text('Enregistrement impossible : $e')));}
    finally{if(mounted)setState(()=>saving=false);}
  }
  void _profile(String p) {
    final presets=<String,Map<String,dynamic>>{
      'balanced':{'notifyCritical':true,'notifyHigh':true,'notifyModerate':true,'notifyInfo':false,'scanFrequency':'daily'},
      'reinforced':{'notifyCritical':true,'notifyHigh':true,'notifyModerate':true,'notifyInfo':true,'scanFrequency':'twiceDaily'},
      'strict':{'notifyCritical':true,'notifyHigh':true,'notifyModerate':true,'notifyInfo':true,'scanFrequency':'twiceDaily'},
      'custom':<String,dynamic>{}
    };
    final next={...values,'profile':p,...presets[p]!};setState(()=>values=next);_save(next);
  }
  Widget _toggle(String key,String label,String help)=>SwitchListTile(
    value:values[key]==true,activeThumbColor:green,title:Text(label),subtitle:Text(help,style:const TextStyle(color:muted,fontSize:12)),
    onChanged:(v){final next={...values,key:v};setState(()=>values=next);_save(next);}
  );
  @override
  Widget build(BuildContext context)=>Scaffold(
    appBar:AppBar(title:const Text('Réglages de protection'),actions:[if(saving)const Padding(padding:EdgeInsets.all(16),child:SizedBox(width:16,height:16,child:CircularProgressIndicator(strokeWidth:2)))]),
    body:loading?const Center(child:CircularProgressIndicator()):ListView(padding:const EdgeInsets.all(16),children:[
      const Text('NIVEAU DE PROTECTION',style:TextStyle(color:green,fontWeight:FontWeight.bold)),
      RadioGroup<String>(
        groupValue: values['profile'] as String,
        onChanged: (v) { if (v != null) _profile(v); },
        child: Column(children: [
          ...[('balanced','Équilibré','Usage quotidien'),('reinforced','Renforcé','Alertes et contrôles plus fréquents'),('strict','Strict','Toutes les alertes et analyses deux fois par jour'),('custom','Personnalisé','Réglages individuels')].map((p)=>RadioListTile<String>(
            value:p.$1,title:Text(p.$2),subtitle:Text(p.$3,style:const TextStyle(color:muted,fontSize:12))
          )),
        ]),
      ),
      const Divider(),const Text('NOTIFICATIONS',style:TextStyle(color:green,fontWeight:FontWeight.bold)),
      _toggle('notifyCritical','Alertes critiques','Menace confirmée ou risque critique'),
      _toggle('notifyHigh','Alertes élevées','Comportement ou connexion dangereux'),
      _toggle('notifyModerate','Alertes modérées','Événement à vérifier'),
      _toggle('notifyInfo','Informations','Rapports non urgents'),
      const Divider(),const Text('PRÉFÉRENCES',style:TextStyle(color:green,fontWeight:FontWeight.bold)),
      _toggle('sound','Son','Préférence sonore des alertes'),
      _toggle('vibration','Vibration','Préférence de vibration'),
      _toggle('announceByVoice','Annonce vocale','Annonce en français des alertes activées si le moteur vocal Android est disponible'),
      DropdownButtonFormField<String>(
        initialValue:values['scanFrequency'] as String,decoration:const InputDecoration(labelText:'Fréquence des analyses planifiées'),
        items:const [DropdownMenuItem(value:'daily',child:Text('Quotidienne')),DropdownMenuItem(value:'twiceDaily',child:Text('Deux fois par jour')),DropdownMenuItem(value:'onDemand',child:Text('À la demande'))],
        onChanged:(v){if(v!=null){final next={...values,'scanFrequency':v};setState(()=>values=next);_save(next);}}
      ),
      const SizedBox(height:14),
      const Text('Les réglages sont stockés localement. Équilibré planifie une analyse quotidienne, Renforcé et Strict deux analyses par jour ; À la demande désactive la planification automatique. Les profils règlent les alertes et la fréquence, mais ne remplacent pas les autorisations Android ni l’activation des services réseau. Les annonces vocales utilisent la synthèse française Android lorsque celle-ci est installée et disponible.',style:TextStyle(color:muted,fontSize:12,height:1.4))
    ])
  );
}
class SecurityHistoryPage extends StatefulWidget {
  const SecurityHistoryPage({super.key});
  @override State<SecurityHistoryPage> createState() => _SecurityHistoryPageState();
}
class _SecurityHistoryPageState extends State<SecurityHistoryPage> {
  late Future<Map<String, dynamic>> _future;
  @override void initState() { super.initState(); _future = _load(); }
  Future<Map<String, dynamic>> _load() => callNative('getSecurityHistory');
  void _refresh() => setState(() => _future = _load());

  @override Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: const Text('Historique de sécurité'), actions: [
      IconButton(onPressed: _refresh, icon: const Icon(Icons.refresh), tooltip: 'Actualiser')
    ]),
    body: FutureBuilder<Map<String, dynamic>>(
      future: _future,
      builder: (context, snapshot) {
        if (snapshot.connectionState == ConnectionState.waiting) {
          return const Center(child: CircularProgressIndicator());
        }
        if (snapshot.hasError || !snapshot.hasData) {
          return Center(child: Padding(
            padding: const EdgeInsets.all(24),
            child: Text('Historique indisponible : ${snapshot.error ?? "erreur inconnue"}', textAlign: TextAlign.center),
          ));
        }
        final items = (snapshot.data!['items'] as List? ?? const []).map((raw) => Map<String, dynamic>.from(raw as Map)).toList();
        if (items.isEmpty) {
          return const Center(child: Padding(
            padding: EdgeInsets.all(24),
            child: Text('Aucun événement enregistré pour le moment. Les analyses, événements réseau et opérations de quarantaine apparaîtront ici.', textAlign: TextAlign.center, style: TextStyle(color: muted)),
          ));
        }
        return RefreshIndicator(
          onRefresh: () async { _refresh(); await _future; },
          child: ListView(padding: const EdgeInsets.all(12), children: [
            Text('${items.length} événements récents · historique local', style: const TextStyle(color: muted)),
            const SizedBox(height: 8),
            ...items.map((item) {
              final type = item['type'] as String? ?? '';
              final icon = switch (type) {
                'antivirus' => Icons.shield_outlined,
                'firewall' => Icons.security,
                'quarantine' => Icons.lock_outline,
                'recovery' => Icons.backup_outlined,
                'scan_summary' => Icons.fact_check_outlined,
                'notification' => Icons.notifications_outlined,
                _ => Icons.info_outline,
              };
              final timestamp = (item['timestamp'] as num?)?.toInt() ?? 0;
              final time = timestamp > 0 ? DateTime.fromMillisecondsSinceEpoch(timestamp).toLocal().toString() : 'Date inconnue';
              return Card(color: panel, child: ListTile(
                leading: Icon(icon, color: green),
                title: Text(item['title']?.toString() ?? 'Événement de sécurité'),
                subtitle: Text('${item['detail'] ?? ''}\n$time'),
                isThreeLine: true,
              ));
            }),
          ]),
        );
      },
    ),
  );
}
class DiagnosticPage extends StatelessWidget {
  const DiagnosticPage({super.key});
  Future<Map<String, dynamic>> _load() async {
    final device = await callNative('getDeviceInfo');
    final security = await callNative('getSecurityCapabilities');
    final yara = await callNative('getYaraDatabaseStatus');
    final firewall = await callNative('getFirewallStatus');
    final downloads = await callNative('getDownloadMonitoringStatus');
    final storage = await callNative('getStorageAccessStatus');
    final publicIntel = await callNative('getPublicIntelStatus');
    final runtime = await callNative('getRuntimeAccessStatus');
    final startup = await callNative('getStartupDiagnostics');
    return {'device': device, 'security': security, 'yara': yara, 'firewall': firewall, 'downloads': downloads, 'storage': storage, 'publicIntel': publicIntel, 'runtime': runtime, 'startup': startup};
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: const Text('Diagnostic IKAR')),
    body: FutureBuilder<Map<String, dynamic>>(
      future: _load(),
      builder: (context, snapshot) {
        if (snapshot.connectionState == ConnectionState.waiting) return const Center(child: CircularProgressIndicator());
        if (snapshot.hasError || !snapshot.hasData) {
          return const Padding(
            padding: EdgeInsets.all(20), child: Text('Diagnostic Android indisponible. Vérifie l’installation de l’APK.', style: TextStyle(color: muted)),
          );
        }
        final d = snapshot.data!;
        final device = d['device'] as Map<String, dynamic>;
        final security = d['security'] as Map<String, dynamic>;
        final yara = d['yara'] as Map<String, dynamic>;
        final firewall = d['firewall'] as Map<String, dynamic>;
        final downloads = d['downloads'] as Map<String, dynamic>;
        final storage = d['storage'] as Map<String, dynamic>;
        final publicIntel = d['publicIntel'] as Map<String, dynamic>;
        final runtime = d['runtime'] as Map<String, dynamic>;
        final startup = d['startup'] as Map<String, dynamic>;
        final lastFailure = (startup['lastFailedStep'] as String? ?? '').trim();
        final lastBootFailure = (startup['lastBootFailedStep'] as String? ?? '').trim();
        return ListView(padding: const EdgeInsets.all(20), children: [
          const Text('DÉMARRAGE IKAR', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
          _row('Dernière étape réussie', (startup['lastSuccessfulStep'] as String?)?.isNotEmpty == true ? '${startup['lastSuccessfulStep']}' : 'Aucune enregistrée'),
          _row('Échecs de démarrage', '${startup['failureCount'] ?? 0}'),
          _row('Dernière étape en échec', lastFailure.isNotEmpty ? lastFailure : 'Aucun échec enregistré'),
          if (lastFailure.isNotEmpty) Padding(
            padding: const EdgeInsets.symmetric(vertical: 4),
            child: Text('${startup['lastFailureType'] ?? ''} — ${startup['lastFailureMessage'] ?? ''}', style: const TextStyle(color: muted, height: 1.3)),
          ),
          _row('Échecs de tâches après redémarrage', '${startup['bootFailureCount'] ?? 0}'),
          _row('Dernière tâche en échec après redémarrage', lastBootFailure.isNotEmpty ? lastBootFailure : 'Aucune enregistrée'),
          if (lastBootFailure.isNotEmpty) Padding(
            padding: const EdgeInsets.symmetric(vertical: 4),
            child: Text('${startup['lastBootFailureType'] ?? ''} — ${startup['lastBootFailureMessage'] ?? ''}', style: const TextStyle(color: muted, height: 1.3)),
          ),
          const SizedBox(height: 12),
          const Text('HISTORIQUE DES 40 DERNIERS ÉVÉNEMENTS', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
          ...((startup['recentEvents'] as List? ?? const [])
              .whereType<Map>()
              .toList()
              .reversed
              .map((rawEvent) {
            final event = Map<String, dynamic>.from(rawEvent);
            final succeeded = event['success'] == true;
            final timestamp = (event['at'] as num?)?.toInt() ?? 0;
            final date = timestamp > 0
                ? DateTime.fromMillisecondsSinceEpoch(timestamp).toLocal().toString()
                : 'Date inconnue';
            final step = event['step']?.toString() ?? 'Étape inconnue';
            final errorType = event['errorType']?.toString() ?? '';
            final message = event['message']?.toString() ?? '';
            return Card(
              color: panel,
              child: ListTile(
                leading: Icon(
                  succeeded ? Icons.check_circle_outline : Icons.error_outline,
                  color: succeeded ? green : Colors.orangeAccent,
                ),
                title: Text(step),
                subtitle: Text([
                  succeeded ? 'Étape terminée' : 'Échec détecté',
                  date,
                  if (!succeeded && errorType.isNotEmpty) errorType,
                  if (!succeeded && message.isNotEmpty) message,
                ].join(' · ')),
                isThreeLine: !succeeded || message.isNotEmpty,
              ),
            );
          })),
          if ((startup['recentEvents'] as List? ?? const []).isEmpty)
            const Padding(
              padding: EdgeInsets.symmetric(vertical: 8),
              child: Text('Aucun événement de démarrage enregistré pour le moment.', style: TextStyle(color: muted)),
            ),
          const SizedBox(height: 16),
          const Text('APPAREIL', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
          _row('Android API', '${device['androidSdk']}'),
          _row('Version IKAR', '${device['appVersion']}'),
          _row('ABI', (device['supportedAbis'] as List).join(', ')),
          const SizedBox(height: 16),
          const Text('MOTEURS ET AUTORISATIONS', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
          _row('YARA natif', security['yaraNativeAvailable'] == true ? 'Disponible' : 'Indisponible'),
          _row('Fichiers de règles YARA', '${security['yaraRuleFiles']}'),
          const SizedBox(height: 16),
          const _Base44PairingCard(),
          const SizedBox(height: 8),
          const Text('BASE YARA FORGE FULL', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
          _row('Base installée et moteur actif', yara['installed'] == true ? 'Oui' : 'Non vérifié'),
          _row('Version installée', (yara['version'] as String?)?.isNotEmpty == true ? '${yara['version']}' : 'Aucune'),
          _row('Fichiers de règles présents au total', '${yara['ruleFilesOnDisk']}'),
          _row('Fichiers locaux IKAR (hors Forge)', '${yara['localRuleFilesOnDisk'] ?? 0}'),
          _row('Fichiers YARA Forge décompressés', '${yara['forgeRuleFilesOnDisk'] ?? 0}'),
          _row('Archive ZIP temporaire présente', yara['archivePresent'] == true ? 'Oui' : 'Non (supprimée après traitement)'),
          _row('Archive décompressée', yara['decompressed'] == true ? 'Oui' : 'Non confirmée'),
          _row('Fichiers validés par libyara', '${yara['validatedRuleFiles']}'),
          _row('Signatures YARA compilées', '${yara['signatureCount'] ?? 0}'),
          _row('Taille décompressée', '${((yara['expandedBytes'] as num? ?? 0) / (1024 * 1024)).toStringAsFixed(1)} Mio'),
          _row('Empreinte SHA-256', (yara['sha256'] as String?)?.isNotEmpty == true ? '${(yara['sha256'] as String).substring(0, 16)}…' : 'Non disponible'),
          Padding(padding: const EdgeInsets.symmetric(vertical: 6), child: Text('${yara['status'] ?? 'État de la base indisponible'}', style: const TextStyle(color: muted, height: 1.3))),
          FilledButton.icon(onPressed: () async {
            await native.invokeMethod('updateYaraDatabaseNow');
            if (context.mounted) ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Mise à jour YARA Forge Full programmée. Actualise le diagnostic après son exécution.')));
          }, icon: const Icon(Icons.sync), label: const Text('Actualiser la base YARA Forge')),
          const SizedBox(height: 16),
          const SizedBox(height: 16),
          const Text('CATALOGUE PUBLIC HORS LIGNE', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
          _row('Empreintes Aprensec/TweetFeed', '${publicIntel['hashCount'] ?? 0}'),
          _row('Vulnérabilités CISA KEV (CVE)', '${publicIntel['cveCount'] ?? 0}'),
          _row('Dernière génération du miroir', (publicIntel['generatedAt'] as String?)?.isNotEmpty == true ? '${publicIntel['generatedAt']}' : 'Pas encore synchronisé'),
          Padding(padding: const EdgeInsets.symmetric(vertical: 6), child: Text('${publicIntel['status'] ?? 'État du catalogue indisponible'}', style: const TextStyle(color: muted, height: 1.3))),
          FilledButton.icon(onPressed: () async {
            await native.invokeMethod('syncPublicIntelNow');
            if (context.mounted) ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Synchronisation du catalogue public programmée. Actualise le diagnostic après son exécution.')));
          }, icon: const Icon(Icons.sync), label: const Text('Actualiser le catalogue public')),
          const SizedBox(height: 16),
          const Text('SOURCES DE RENSEIGNEMENT ACTIVES', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
          const Text('YARA Forge Full analyse les fichiers localement. Le catalogue public utilise Aprensec, les signalements communautaires TweetFeed et CISA KEV pour les vulnérabilités. Les flux Abuse.ch ne sont plus utilisés.', style: TextStyle(color: muted, height: 1.4)),
          const SizedBox(height: 16),
          const Text('ACTUALISATION DES BASES ACTIVES', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
          const Text('YARA Forge Full et le catalogue public sont actualisés séparément. Les résultats et les dates affichés proviennent des états locaux réels.', style: TextStyle(color: muted, height: 1.4)),
          FilledButton.icon(onPressed: () async {
            final result = await native.invokeMethod<Map>('updateAllThreatDatabasesNow');
            if (!context.mounted) return;
            ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(
              result?['message']?.toString() ?? 'Actualisations programmées.'
            )));
          }, icon: const Icon(Icons.sync), label: const Text('Actualiser YARA et le catalogue public')),
          const SizedBox(height: 16),
          const SizedBox(height: 16),
          const Text('FONCTIONNEMENT EN ARRIÈRE-PLAN', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
          _row('Optimisation batterie', runtime['batteryOptimizationExempt'] == true ? 'IKAR exempté' : 'Optimisation Android active'),
          _row('Mode économie d’énergie', runtime['powerSaveMode'] == true ? 'Activé' : 'Désactivé'),
          _row('Notifications Android', runtime['postNotificationsGranted'] == true ? 'Autorisation accordée' : 'Autorisation refusée'),
          _row('Service de lecture notifications', runtime['notificationListenerEnabled'] == true ? 'Autorisé' : 'Non autorisé'),
          _row('Accès au stockage partagé', storage['allFilesAccessGranted'] == true ? 'Étendu autorisé' : 'SAF recommandé'),
          _row('Dossier téléchargements', downloads['enabled'] == true ? 'Surveillance planifiée' : 'Non configuré'),
          _row('Pare-feu DNS', firewall['dnsFirewallRunning'] == true ? 'Actif' : 'Arrêté'),
          const SizedBox(height: 12),
          FilledButton.icon(onPressed: () async { await native.invokeMethod('openBatteryOptimizationSettings'); }, icon: const Icon(Icons.battery_saver), label: const Text('Vérifier les restrictions batterie Android')),
          FilledButton.icon(onPressed: () async { await native.invokeMethod('openNotificationAccessSettings'); }, icon: const Icon(Icons.notifications), label: const Text('Configurer la lecture des notifications')),
          FilledButton.icon(onPressed: () async { await native.invokeMethod('openUsageAccessSettings'); }, icon: const Icon(Icons.query_stats), label: const Text('Configurer les statistiques')),
          const Text('Le choix SAF du dossier Téléchargements est préférable à l’accès global. L’accès étendu est facultatif et ne permet jamais de lire les données privées des autres applications.', style: TextStyle(color: muted, height: 1.4)),
          const SizedBox(height: 16),
          const Text('Les autorisations et états techniques ne garantissent pas une protection complète du téléphone. Les limites Android sont conservées.', style: TextStyle(color: muted, height: 1.4)),
        ]);
      },
    ),
  );

  Widget _row(String label, String value) => Padding(
    padding: const EdgeInsets.symmetric(vertical: 7),
    child: Row(children: [
      Expanded(child: Text(label, style: const TextStyle(color: muted))),
      const SizedBox(width: 12),
      Flexible(child: Text(value, textAlign: TextAlign.end, style: const TextStyle(fontWeight: FontWeight.w600))),
    ]),
  );
}

class AssistantChatPage extends StatefulWidget {
  const AssistantChatPage({super.key});
  @override
  State<AssistantChatPage> createState() => _AssistantChatPageState();
}

class _AssistantChatPageState extends State<AssistantChatPage> {
  final _controller = TextEditingController();
  final _scrollController = ScrollController();
  final List<Map<String, dynamic>> _messages = [];
  bool _busy = false;
  bool _onlineConfigured = false;
  bool _testingConnection = false;
  String _selectedProvider = 'gemini';
  bool _savingProvider = false;

  @override
  void initState() {
    super.initState();
    _loadAiStatus();
  }

  Future<void> _loadAiStatus() async {
    try {
      final status = await callNative('getAiApiStatus');
      if (mounted) {
        setState(() {
          _onlineConfigured = status['configured'] == true;
          final provider = status['provider']?.toString();
          if (provider == 'gemini' || provider == 'huggingface') {
            _selectedProvider = provider!;
          }
        });
      }
    } catch (_) {
      if (mounted) setState(() => _onlineConfigured = false);
    }
  }

  Future<void> _selectProvider(String? provider) async {
    if (provider == null || _savingProvider || provider == _selectedProvider) return;
    setState(() => _savingProvider = true);
    try {
      await callNative('saveAiProvider', {'provider': provider});
      if (!mounted) return;
      setState(() => _selectedProvider = provider);
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Fournisseur IA sélectionné : ${provider == 'gemini' ? 'Gemini Flash' : 'Hugging Face'}.')),
      );
    } catch (error) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Impossible de changer de fournisseur : ${error.toString().replaceFirst('Exception: ', '')}')),
      );
    } finally {
      if (mounted) setState(() => _savingProvider = false);
    }
  }

  Future<void> _testConnection() async {
    if (_testingConnection) return;
    setState(() => _testingConnection = true);
    try {
      final result = await callNative('testAiConnection');
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Connexion Vercel + ${_selectedProvider == 'gemini' ? 'Gemini Flash' : 'Hugging Face'} confirmée (${result['model'] ?? 'modèle distant'}).')),
      );
    } catch (error) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Test de connexion échoué : ${error.toString().replaceFirst('Exception: ', '')}')),
      );
    } finally {
      if (mounted) setState(() => _testingConnection = false);
    }
  }

  Future<void> _executeAgentAction(Map<String, dynamic> action) async {
    final actionId = action['id']?.toString() ?? '';
    final params = action['parameters'] is Map ? Map<String, dynamic>.from(action['parameters'] as Map) : <String, dynamic>{};
    final needsConfirmation = action['requiresConfirmation'] == true;
    var confirmed = false;
    if (needsConfirmation) {
      confirmed = await showDialog<bool>(context: context, builder: (dialogContext) => AlertDialog(
        title: const Text('Confirmer l’action IKAR'),
        content: Text(actionId == 'open_app' ? 'Gemini propose d’ouvrir ${params['app_name']?.toString() ?? 'cette application'}. Autorises-tu cette ouverture ?' : 'Autorises-tu cette action ?'),
        actions: [TextButton(onPressed: () => Navigator.pop(dialogContext, false), child: const Text('Annuler')), FilledButton(onPressed: () => Navigator.pop(dialogContext, true), child: const Text('Confirmer'))],
      )) ?? false;
      if (!confirmed || !mounted) return;
    }
    try {
      final result = await callNative('executeAgentAction', {'actionId': actionId, 'parameters': params, 'confirmed': confirmed});
      if (!mounted) return;
      final message = actionId == 'device_status' ? 'Diagnostic de l’appareil récupéré.' : actionId == 'protection_status' ? 'État des protections récupéré.' : 'Application ouverte : ${result['appName']?.toString() ?? params['app_name']?.toString() ?? 'OK'}';
      setState(() => _messages.add({'role': 'assistant', 'text': message}));
    } catch (error) {
      if (!mounted) return;
      setState(() => _messages.add({'role': 'assistant', 'text': 'Action non exécutée : ${error.toString().replaceFirst('Exception: ', '')}'}));
    }
  }

  @override
  void dispose() {
    _controller.dispose();
    _scrollController.dispose();
    super.dispose();
  }

  Future<void> _send() async {
    final question = _controller.text.trim();
    if (question.isEmpty || _busy) return;
    final history = _messages.map((item) => {
      'role': item['role'] ?? 'user',
      'content': item['text'] ?? '',
    }).toList();
    setState(() {
      _messages.add({'role': 'user', 'text': question});
      _controller.clear();
      _busy = true;
    });
    try {
      final response = await callNative('chat', {'message': question, 'history': history});
      if (!mounted) return;
      final plan = response['agentPlan'] is Map ? Map<String, dynamic>.from(response['agentPlan'] as Map) : null;
      final action = plan?['action'] is Map ? Map<String, dynamic>.from(plan!['action'] as Map) : null;
      setState(() => _messages.add({
        'role': 'assistant',
        'text': (response['answer'] ?? 'Le moteur IKAR n’a retourné aucune réponse.').toString(),
        if (action != null && action['id'] != 'none') 'agentAction': action,
      }));
      if (response['mode'] == 'offline-fallback' && mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('IA en ligne indisponible : ${response['fallbackReason'] ?? 'mode hors connexion'}')),
        );
      }
    } catch (error) {
      if (!mounted) return;
      setState(() => _messages.add({
        'role': 'assistant',
        'text': 'Le moteur natif est indisponible : ${error.toString().replaceFirst('Exception: ', '')}',
      }));
    } finally {
      if (mounted) {
        setState(() => _busy = false);
        WidgetsBinding.instance.addPostFrameCallback((_) {
          if (_scrollController.hasClients) {
            _scrollController.animateTo(
              _scrollController.position.maxScrollExtent,
              duration: const Duration(milliseconds: 220),
              curve: Curves.easeOut,
            );
          }
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(
      title: const Text('Assistant IKAR'),
      actions: [
        IconButton(
          tooltip: _onlineConfigured ? 'Modèle IA en ligne configuré' : 'Tester la connexion IA',
          onPressed: _testingConnection ? null : _testConnection,
          icon: Icon(_onlineConfigured ? Icons.cloud_done : Icons.cloud_off, color: _onlineConfigured ? green : muted),
        ),
      ],
    ),
    body: SafeArea(child: Column(children: [
      Container(
        width: double.infinity,
        color: panel,
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              _onlineConfigured
                ? 'Connexion IA configurée via Vercel. Fournisseur sélectionné : ${_selectedProvider == 'gemini' ? 'Gemini Flash' : 'Hugging Face'}. En cas de panne, IKAR utilise son moteur local.'
                : 'Authentification automatique Firebase en attente de configuration dans la compilation. Gemini Flash sera utilisé dès que le service sera disponible.',
              style: const TextStyle(color: muted, fontSize: 12),
            ),
            const SizedBox(height: 10),
            DropdownButtonFormField<String>(
              initialValue: _selectedProvider,
              decoration: const InputDecoration(
                labelText: 'Fournisseur IA',
                border: OutlineInputBorder(),
                isDense: true,
              ),
              items: const [
                DropdownMenuItem(value: 'gemini', child: Text('Google Gemini Flash')),
                DropdownMenuItem(value: 'huggingface', child: Text('Hugging Face')),
              ],
              onChanged: _savingProvider ? null : _selectProvider,
            ),
            if (_onlineConfigured) Align(
              alignment: Alignment.centerRight,
              child: TextButton.icon(
                onPressed: _testingConnection ? null : _testConnection,
                icon: _testingConnection
                  ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                  : const Icon(Icons.network_check),
                label: Text(_testingConnection ? 'Test en cours…' : 'Tester la connexion'),
              ),
            ),
          ],
        ),
      ),
      Expanded(
        child: _messages.isEmpty
          ? const Center(child: Padding(
              padding: EdgeInsets.all(28),
              child: Text('Bonjour. Pose une question sur IKAR, la sécurité ou les fonctions disponibles.', textAlign: TextAlign.center, style: TextStyle(color: muted)),
            ))
          : ListView.builder(
              controller: _scrollController,
              padding: const EdgeInsets.all(14),
              itemCount: _messages.length + (_busy ? 1 : 0),
              itemBuilder: (context, index) {
                if (index == _messages.length) {
                  return const Align(alignment: Alignment.centerLeft, child: Padding(
                    padding: EdgeInsets.all(12), child: CircularProgressIndicator(),
                  ));
                }
                final message = _messages[index];
                final user = message['role'] == 'user';
                return Align(
                  alignment: user ? Alignment.centerRight : Alignment.centerLeft,
                  child: Container(
                    constraints: const BoxConstraints(maxWidth: 340),
                    margin: const EdgeInsets.symmetric(vertical: 5),
                    padding: const EdgeInsets.all(13),
                    decoration: BoxDecoration(
                      color: user ? const Color(0xFF174A2B) : panel,
                      borderRadius: BorderRadius.circular(16),
                      border: Border.all(color: user ? green.withValues(alpha: 0.35) : const Color(0xFF26352B)),
                    ),
                    child: Column(crossAxisAlignment: CrossAxisAlignment.start, mainAxisSize: MainAxisSize.min, children: [
                      Text(message['text']?.toString() ?? '', style: const TextStyle(height: 1.4)),
                      if (message['agentAction'] is Map) ...[
                        const SizedBox(height: 10),
                        Builder(builder: (context) {
                          final action = Map<String, dynamic>.from(message['agentAction'] as Map);
                          final id = action['id']?.toString() ?? '';
                          final params = action['parameters'] is Map ? Map<String, dynamic>.from(action['parameters'] as Map) : <String, dynamic>{};
                          final label = id == 'device_status' ? 'Consulter l’état de l’appareil' : id == 'protection_status' ? 'Consulter les protections' : 'Ouvrir ${params['app_name']?.toString() ?? 'application'}';
                          return OutlinedButton.icon(onPressed: _busy ? null : () => _executeAgentAction(action), icon: const Icon(Icons.play_arrow), label: Text(label));
                        }),
                      ],
                    ]),
                  ),
                );
              },
            ),
      ),
      Padding(
        padding: const EdgeInsets.fromLTRB(12, 8, 12, 12),
        child: Row(children: [
          Expanded(child: TextField(
            controller: _controller,
            minLines: 1,
            maxLines: 4,
            textInputAction: TextInputAction.send,
            onSubmitted: (_) => _send(),
            decoration: InputDecoration(
              hintText: 'Écris à IKAR…',
              filled: true,
              fillColor: panel,
              border: OutlineInputBorder(borderRadius: BorderRadius.circular(18), borderSide: BorderSide.none),
            ),
          )),
          const SizedBox(width: 8),
          IconButton.filled(
            onPressed: _busy ? null : _send,
            icon: const Icon(Icons.send),
            tooltip: 'Envoyer',
          ),
        ]),
      ),
    ])),
  );
}

class _Base44PairingCard extends StatefulWidget {
  const _Base44PairingCard();

  @override
  State<_Base44PairingCard> createState() => _Base44PairingCardState();
}

class _Base44PairingCardState extends State<_Base44PairingCard> {
  final _code = TextEditingController();
  bool _busy = false;
  String _message = 'Génère un code temporaire dans le tableau de bord Base44, puis saisis-le ici.';

  @override
  void dispose() {
    _code.dispose();
    super.dispose();
  }

  Future<void> _pair() async {
    if (_busy) return;
    setState(() { _busy = true; _message = 'Appairage en cours…'; });
    try {
      final result = await callNative('pairBase44Device', {'code': _code.text.trim()});
      if (!mounted) return;
      setState(() { _message = result['message']?.toString() ?? 'Appareil appairé.'; _code.clear(); });
    } catch (error) {
      if (!mounted) return;
      setState(() { _message = error.toString().replaceFirst('Exception: ', ''); });
    } finally {
      if (mounted) setState(() { _busy = false; });
    }
  }

  @override
  Widget build(BuildContext context) => Card(
    color: panel,
    child: Padding(
      padding: const EdgeInsets.all(14),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        const Text('CONNEXION AU TABLEAU DE BORD BASE44', style: TextStyle(color: green, fontWeight: FontWeight.bold)),
        const SizedBox(height: 6),
        const Text('Le code est à usage unique et expire après 10 minutes. Le jeton propre à cet appareil est ensuite chiffré avec Android Keystore.', style: TextStyle(color: muted, height: 1.35)),
        const SizedBox(height: 10),
        TextField(
          controller: _code,
          keyboardType: TextInputType.number,
          maxLength: 10,
          inputFormatters: [FilteringTextInputFormatter.digitsOnly],
          decoration: const InputDecoration(
            labelText: 'Code d’appairage à 10 chiffres',
            counterText: '',
            border: OutlineInputBorder(),
          ),
        ),
        const SizedBox(height: 8),
        SizedBox(
          width: double.infinity,
          child: FilledButton.icon(
            onPressed: _busy ? null : _pair,
            icon: _busy ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2)) : const Icon(Icons.link),
            label: Text(_busy ? 'Appairage…' : 'Connecter IKAR à Base44'),
          ),
        ),
        const SizedBox(height: 8),
        Text(_message, style: const TextStyle(color: muted, height: 1.3)),
      ]),
    ),
  );
}
