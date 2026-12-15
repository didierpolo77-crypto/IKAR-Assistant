# IKAR — Audit des branches et fonctionnalités

Date de l'audit : 2026-12-13
Branche de référence examinée : `feature/base44-secure-device-pairing-2026-12-12` (PR #28)

## Résultat général

Aucune branche, PR, aucun commit ni fichier historique n'a été supprimé ou fusionné pendant cet audit. Les vérifications ci-dessous servent à éviter les fusions en double ou les régressions.

## Améliorations déjà présentes dans la ligne actuelle

- PR #18 — démarrage différé des composants optionnels et initialisation YARA hors du thread UI : les commits de cette branche sont déjà dans l'ascendance de la branche de référence.
- PR #20 — comptage YARA / analyse antivirus en arrière-plan : les commits sont déjà dans l'ascendance de la branche de référence.
- PR #21 — état de planification des analyses d'applications, notifications de fin et inventaire YARA : les mêmes changements sont présents dans les fichiers actuels vérifiés.
- PR #26 → PR #27 → PR #28 — ligne d'intégration actuelle : application Flutter, moteur antivirus et YARA, pare-feu, quarantaine, tableau de bord, catalogue public et appairage Base44.
- PR #23 — synchronisation du catalogue public : le fichier `PublicIntelSyncWorker.kt` est présent sur la branche actuelle. Les sources Aprensec, TweetFeed et CISA KEV y sont identifiées séparément.
- PR #24 — compilation signée ARMv7 : le workflow actuel `android-latest-signed-release-armv7.yml` est présent et cible `armeabi-v7a`. Le workflow de PR #24 n'est donc pas à recopier automatiquement.

## Branches examinées sans fusion automatique

- PR #22 / `feature/yara-forge-streaming-armv7` : contient un comptage YARA complémentaire des chaînes. La branche actuelle dispose déjà d'un comptage des règles compilées, d'une validation libyara, d'un inventaire Forge distinct des règles locales et de contrôles d'espace disque réels. Le worker actuel est plus développé ; remplacer le fichier par l'ancienne version ferait perdre des protections. Aucun remplacement global effectué.
- `feature/ikar-all-notifications-unlimited-yara-file-scan` : non retenue telle quelle. Sa version du scanner retire des garde-fous de taille/espace et des contrôles de validation ; sa quarantaine retire la vérification cryptographique SHA-256 et les garanties de restauration présentes dans la version actuelle. Sa logique de notifications ne conserve pas tous les diagnostics et contrôles de connexion de la version actuelle.
- `fix/firewall-startup-isolation-2026-12-08` et `fix/firewall-service-startup-safety-2026-12-08` : les fichiers de service pare-feu comparés sont identiques à la version actuelle pour le composant examiné. Le démarrage est déjà différé dans `MainActivity.kt`. Pas de copie en double.
- `feature/ikar-security-dashboard-firewall` : la différence repérée concerne le workflow Firebase, pas une fonctionnalité pare-feu à réintégrer.
- PR #25 et les branches anciennes de migration/signature : elles ne doivent pas remplacer la ligne actuelle ; leur historique est conservé.

## Point à corriger dans la ligne actuelle

L'audit du code actif a trouvé des références résiduelles à MalwareBazaar, ThreatFox et URLhaus dans `MainActivity.kt` et dans l'interface de diagnostic Flutter. Cela contredit le périmètre demandé. Ces références doivent être retirées du parcours actif, après vérification des appels et des tests, sans effacer les fichiers historiques ni toucher aux données YARA Forge / Aprensec / TweetFeed / CISA KEV.

## Décision de fusion

Aucune fusion ni cherry-pick n'a été nécessaire à ce stade : les correctifs de stabilité, le pare-feu, YARA et la compilation ARMv7 déjà confirmés sont présents dans la ligne actuelle ou ont été dépassés par une version plus récente. Les fonctionnalités résiduelles abandonnées constituent le prochain correctif ciblé.

## Limites de validation

Cet audit est une comparaison de sources et d'historique GitHub. Il ne prouve pas que l'application installée fonctionne correctement. Les tests de compilation, l'APK signé, le test sur l'Infinix et la résolution de l'ANR restent à valider séparément.

## Nettoyage des intégrations retirées — 2026-12-15

Correctifs appliqués sur la branche de référence :

- Retrait des actions MethodChannel qui enregistraient des clés ou programmaient MalwareBazaar, ThreatFox et URLhaus.
- Ajout au démarrage d'une annulation des travaux WorkManager persistants associés aux anciens flux (URLhaus, ThreatFox et MalwareBazaar), afin que les anciennes planifications déjà enregistrées ne continuent pas après mise à jour.
- Suppression de ces flux de l'analyse des fichiers sélectionnés, des APK installés et des téléchargements ; les analyses locales SHA-256/YARA et le catalogue public retenu sont conservés.
- Retrait des appels ThreatFox et des anciennes listes URLhaus du navigateur intégré et du snapshot pare-feu.
- Les règles de domaines bloqués ajoutées explicitement par l'utilisateur restent actives ; les anciennes lignes de flux conservées dans SQLite ne sont plus utilisées pour bloquer.
- Nettoyage de l'écran de diagnostic : seules YARA Forge Full et les sources Aprensec, TweetFeed et CISA KEV y sont présentées.
- Le bouton d'actualisation globale programme désormais YARA Forge Full et le catalogue public.

Les fichiers historiques d'intégration et leurs données locales n'ont pas été supprimés : ils sont conservés pour préserver l'historique et éviter toute perte de données. Ils ne sont plus appelés par le parcours actif examiné.

### Validation

- Vérification des références dans les fichiers Android/Flutter modifiés : aucune action de clé ni aucun appel actif aux anciens flux ne subsiste dans les parcours scanner, navigateur, pare-feu et écran de diagnostic.
- Les workflows GitHub Actions ont été déclenchés par les commits de la branche ; résultat final de compilation/analyse encore en attente au moment de cette mise à jour.
- Le test sur appareil Infinix X6532C et la validation de l'ANR restent à effectuer. Aucun APK n'est déclaré livré avant la fin des workflows et les tests d'installation.
