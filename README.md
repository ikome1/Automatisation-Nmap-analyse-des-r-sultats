# 🔍 Automatisation Nmap + Analyse des Résultats

Un outil Python complet pour automatiser les scans Nmap, parser les résultats XML et générer des rapports détaillés avec analyse de sécurité.

## ✨ Fonctionnalités

- ✅ **Automatisation Nmap** - Lance des scans Nmap via Python avec différents types de scan
- 📊 **Parsing XML** - Parse automatiquement les résultats XML de Nmap
- 🔍 **Détection de services obsolètes** - Identifie les versions de services vulnérables ou obsolètes
- ⚠️ **Détection de mauvaise configuration** - Détecte les services non chiffrés et mal configurés
- 📝 **Génération de rapports** - Génère des rapports détaillés en format TXT et JSON
- 🎯 **Analyse de sécurité** - Classification automatique des risques (CRITIQUE, ÉLEVÉ, MOYEN, FAIBLE)
- 🔄 **Réutilisation de scans** - Possibilité d'analyser des fichiers XML existants

## 📋 Prérequis

### 1. Python 3.6 ou supérieur

```bash
python3 --version
```

### 2. Nmap installé sur le système

**macOS:**
```bash
brew install nmap
```

**Linux (Debian/Ubuntu):**
```bash
sudo apt-get update
sudo apt-get install nmap
```

**Linux (RedHat/CentOS/Fedora):**
```bash
sudo yum install nmap
# ou
sudo dnf install nmap
```

**Windows:**
- Télécharger depuis https://nmap.org/download.html
- Installer et ajouter au PATH

**Vérifier l'installation:**
```bash
nmap --version
```

## 🚀 Installation

1. Clonez ou téléchargez le projet

2. Aucune dépendance Python externe requise - utilise uniquement les bibliothèques standard

3. Rendez le script exécutable (optionnel):
```bash
chmod +x automatisation.py
```

## 📖 Utilisation

### Utilisation de base

```bash
python3 automatisation.py <cible>
```

Exemple :
```bash
python3 automatisation.py 192.168.1.1
python3 automatisation.py scanme.nmap.org
```

### Options disponibles

```bash
python3 automatisation.py <cible> [options]
```

**Options :**

- `--scan-type, -t TYPE` : Type de scan (`quick`, `normal`, `comprehensive`, `stealth`, `intense`)
  - `quick` : Scan rapide (ports les plus communs)
  - `normal` : Scan normal (ports 1-1000) - **défaut**
  - `comprehensive` : Scan complet (tous les ports)
  - `stealth` : Scan furtif (SYN scan)
  - `intense` : Scan intense (tous les ports, vitesse maximale)

- `--output-dir, -o DIR` : Répertoire de sortie pour les rapports (défaut: `reports`)

- `--json-only` : Générer uniquement le rapport JSON

- `--txt-only` : Générer uniquement le rapport TXT

- `--no-scan` : Analyser uniquement un fichier XML existant (utilise le fichier dans `output-dir`)

- `--xml-file, -x FILE` : Chemin vers un fichier XML Nmap existant à analyser

### Exemples d'utilisation

**Scan normal (recommandé pour commencer):**
```bash
python3 automatisation.py 192.168.1.1
```

**Scan rapide (ports communs uniquement):**
```bash
python3 automatisation.py 192.168.1.1 --scan-type quick
```

**Scan complet (tous les ports):**
```bash
python3 automatisation.py 192.168.1.1 --scan-type comprehensive
```

**Scan furtif:**
```bash
python3 automatisation.py 192.168.1.1 --scan-type stealth
```

**Générer uniquement le rapport JSON:**
```bash
python3 automatisation.py 192.168.1.1 --json-only
```

**Générer uniquement le rapport TXT:**
```bash
python3 automatisation.py 192.168.1.1 --txt-only
```

**Sauvegarder dans un répertoire personnalisé:**
```bash
python3 automatisation.py 192.168.1.1 --output-dir mes_rapports
```

**Analyser un fichier XML existant:**
```bash
python3 automatisation.py 192.168.1.1 --xml-file mon_scan.xml
# ou
python3 automatisation.py 192.168.1.1 --no-scan
```

**Combinaison d'options:**
```bash
python3 automatisation.py example.com --scan-type comprehensive --output-dir results --txt-only
```

## 📊 Types de risques détectés

### 🔴 CRITIQUE
- Vulnérabilités détectées par les scripts NSE de Nmap
- Services avec exploits connus

### 🟠 ÉLEVÉ
- Versions obsolètes de services critiques (SSH, Apache, nginx, etc.)
- Services non chiffrés critiques (Telnet, VNC non sécurisé)
- Services avec failles de sécurité connues

### 🔵 MOYEN
- Versions obsolètes de services moins critiques
- Services non chiffrés (FTP, HTTP non sécurisé)
- Services avec configuration non sécurisée

### 🟢 FAIBLE
- Services avec versions légèrement obsolètes
- Recommandations d'amélioration

## 🔍 Services analysés

L'outil détecte automatiquement les problèmes pour les services suivants :

- **SSH** - Versions obsolètes (OpenSSH < 7.0)
- **Apache** - Versions obsolètes (< 2.4.41)
- **nginx** - Versions obsolètes (< 1.18)
- **MySQL** - Versions obsolètes (< 5.7)
- **PostgreSQL** - Versions obsolètes (< 9.6)
- **Samba** - Versions obsolètes (< 4.5)
- **FTP** - Versions obsolètes et non chiffré
- **IIS** - Versions obsolètes (< 10.0)
- **PHP** - Versions obsolètes (< 7.4)
- **OpenSSL** - Versions obsolètes (< 1.1.1)

Et détecte les services non chiffrés :
- Telnet (23)
- FTP (21)
- HTTP (80)
- VNC (5900)
- IMAP non sécurisé (143)
- POP3 non sécurisé (110)
- SMTP non sécurisé (25)

## 📝 Format des rapports

### Rapport TXT

Le rapport TXT contient :
- Informations générales du scan
- Liste complète des ports ouverts avec services
- Détails des versions détectées
- Résultats des scripts NSE
- Analyse de sécurité complète
- Recommandations pour chaque problème détecté

### Rapport JSON

Le rapport JSON contient toutes les informations structurées :
- Métadonnées (date, cible, version du rapport)
- Informations complètes du scan
- Données des hôtes (adresses IP, OS, ports)
- Analyse de sécurité avec résumé et détails

**Exemple de structure JSON:**
```json
{
  "metadata": {
    "target": "192.168.1.1",
    "scan_date": "2024-01-15 10:30:45",
    "generation_date": "2024-01-15T10:35:00",
    "report_version": "1.0"
  },
  "scan_info": {
    "type": "syn",
    "protocol": "tcp",
    "numservices": "1000"
  },
  "hosts": [...],
  "security_analysis": {
    "summary": {
      "critical": 0,
      "high": 2,
      "medium": 5,
      "low": 3
    },
    "issues": {...}
  }
}
```

## 📂 Structure des fichiers générés

```
reports/
├── nmap_scan_192.168.1.1.xml           # Fichier XML Nmap original
├── rapport_192.168.1.1_20240115_103000.txt  # Rapport texte
└── rapport_192.168.1.1_20240115_103000.json # Rapport JSON
```

## 🔧 Fonctionnalités avancées

### Réutilisation de scans existants

Si vous avez déjà un fichier XML de Nmap, vous pouvez l'analyser directement :

```bash
# Option 1: Spécifier le fichier XML
python3 automatisation.py 192.168.1.1 --xml-file mon_scan.xml

# Option 2: Utiliser le fichier XML dans le répertoire de sortie
python3 automatisation.py 192.168.1.1 --no-scan
```

### Intégration dans des scripts

Vous pouvez intégrer cet outil dans vos scripts Python :

```python
from automatisation import NmapAutomation, SecurityAnalyzer, ReportGenerator

# Lance un scan
nmap = NmapAutomation('192.168.1.1', 'normal', 'reports')
nmap.run_nmap_scan()

# Parse les résultats
results = nmap.parse_xml_results()

# Analyse de sécurité
analyzer = SecurityAnalyzer(results)
issues = analyzer.analyze()

# Génère les rapports
report_gen = ReportGenerator(results, issues, 'reports')
report_gen.generate_txt_report()
report_gen.generate_json_report()
```

## ⚠️ Avertissements légaux

- Ce script est destiné à un usage éducatif et pour l'audit de sécurité de vos propres systèmes
- **NE SCANNEZ PAS** des systèmes sans autorisation explicite
- Le scan de ports non autorisé peut être illégal dans de nombreux pays
- Assurez-vous d'avoir les autorisations nécessaires avant d'utiliser cet outil
- Les scans complets ou intenses peuvent être détectés par les systèmes de détection d'intrusion

## 🐛 Dépannage

**Erreur : "Nmap n'est pas installé"**
- Installez Nmap selon votre système (voir section Prérequis)
- Vérifiez que Nmap est dans votre PATH : `which nmap`

**Erreur : "Permission denied"**
- Sur certains systèmes, les scans SYN nécessitent des privilèges root
- Utilisez `sudo` si nécessaire : `sudo python3 automatisation.py ...`
- Ou utilisez un type de scan qui ne nécessite pas de privilèges root

**Scan très lent**
- Utilisez `--scan-type quick` pour un scan rapide
- Le scan `comprehensive` scanne tous les 65535 ports et peut prendre beaucoup de temps

**Pas de résultats dans le rapport**
- Vérifiez que des ports sont bien ouverts sur la cible
- Le rapport ne contient que les ports ouverts détectés

## 📚 Ressources

- [Documentation Nmap](https://nmap.org/book/)
- [Nmap Scripting Engine](https://nmap.org/book/nse.html)
- [Format XML de Nmap](https://nmap.org/book/nmap-dtd.html)

## 📄 Licence

Ce projet est fourni tel quel, à des fins éducatives.

## 👤 Auteur

Automatisation Nmap + Analyse des Résultats - Projet Python

---

**Note** : Utilisez cet outil de manière responsable et éthique. Le scan de ports non autorisé est illégal dans la plupart des juridictions.

