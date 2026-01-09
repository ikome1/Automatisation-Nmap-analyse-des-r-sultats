# 📦 Guide d'Installation - Automatisation Nmap

## Installation de Nmap

### macOS

```bash
# Utiliser Homebrew (recommandé)
brew install nmap

# Vérifier l'installation
nmap --version
```

### Linux (Debian/Ubuntu)

```bash
sudo apt-get update
sudo apt-get install nmap

# Vérifier l'installation
nmap --version
```

### Linux (RedHat/CentOS/Fedora)

```bash
# Pour CentOS/RHEL 7
sudo yum install nmap

# Pour CentOS/RHEL 8+ et Fedora
sudo dnf install nmap

# Vérifier l'installation
nmap --version
```

### Windows

1. Télécharger Nmap depuis : https://nmap.org/download.html
2. Installer l'exécutable
3. Ajouter Nmap au PATH système
4. Vérifier dans un terminal :
```cmd
nmap --version
```

## Vérification de l'installation

Après l'installation, vérifiez que Nmap fonctionne :

```bash
nmap --version
```

Vous devriez voir quelque chose comme :
```
Nmap version 7.94 ( https://nmap.org )
```

## Test rapide

Une fois Nmap installé, testez le script :

```bash
cd "/Users/idrissakome/Desktop/projet python/Automatisation Nmap + analyse des résultats"
python3 automatisation.py scanme.nmap.org --scan-type quick
```

## Privilèges root (optionnel)

Certains types de scans (comme `stealth`) nécessitent des privilèges root sur Linux. Vous pouvez utiliser `sudo` :

```bash
sudo python3 automatisation.py 192.168.1.1 --scan-type stealth
```

**Note :** Les scans `normal` et `quick` n'ont généralement pas besoin de privilèges root.

