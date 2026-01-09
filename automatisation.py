#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Automatisation Nmap + Analyse des Résultats
Lance des scans Nmap, parse les résultats XML et génère des rapports détaillés
"""

import subprocess
import xml.etree.ElementTree as ET
import json
import argparse
import os
import sys
from datetime import datetime
from typing import Dict, List, Optional, Tuple
import re

# Dictionnaire des services et leurs versions obsolètes / vulnérables connues
VULNERABLE_VERSIONS = {
    'SSH': {
        'old_versions': ['OpenSSH 5', 'OpenSSH 4', 'OpenSSH 3', 'OpenSSH 2'],
        'min_safe_version': 'OpenSSH 7.0',
        'recommendation': 'Mettre à jour vers OpenSSH 8.0 ou supérieur'
    },
    'Apache': {
        'old_versions': ['Apache 2.0', 'Apache 1.3', 'Apache/2.2', 'Apache/2.0'],
        'min_safe_version': 'Apache 2.4.41',
        'recommendation': 'Mettre à jour vers Apache 2.4.50+ ou dernière version stable'
    },
    'nginx': {
        'old_versions': ['nginx 1.0', 'nginx 1.2', 'nginx 1.4', 'nginx 1.6'],
        'min_safe_version': 'nginx 1.18',
        'recommendation': 'Mettre à jour vers nginx 1.20+ ou dernière version stable'
    },
    'MySQL': {
        'old_versions': ['MySQL 5.0', 'MySQL 5.1', 'MySQL 5.5', 'MySQL 5.6'],
        'min_safe_version': 'MySQL 5.7',
        'recommendation': 'Mettre à jour vers MySQL 8.0+ ou MariaDB 10.5+'
    },
    'PostgreSQL': {
        'old_versions': ['PostgreSQL 8', 'PostgreSQL 9.0', 'PostgreSQL 9.1', 'PostgreSQL 9.2'],
        'min_safe_version': 'PostgreSQL 9.6',
        'recommendation': 'Mettre à jour vers PostgreSQL 13+ ou dernière version stable'
    },
    'Samba': {
        'old_versions': ['Samba 3.0', 'Samba 3.2', 'Samba 3.4', 'Samba 3.6'],
        'min_safe_version': 'Samba 4.5',
        'recommendation': 'Mettre à jour vers Samba 4.15+ ou dernière version stable'
    },
    'FTP': {
        'old_versions': ['vsftpd 2.0', 'vsftpd 2.1', 'ProFTPD 1.2', 'ProFTPD 1.3'],
        'min_safe_version': 'vsftpd 3.0 ou ProFTPD 1.3.6',
        'recommendation': 'Mettre à jour vers la dernière version stable'
    },
    'IIS': {
        'old_versions': ['IIS 6.0', 'IIS 7.0', 'IIS 7.5', 'IIS 8.0'],
        'min_safe_version': 'IIS 10.0',
        'recommendation': 'Mettre à jour vers IIS 10.0+ ou migrer vers des solutions modernes'
    },
    'PHP': {
        'old_versions': ['PHP 5.0', 'PHP 5.1', 'PHP 5.2', 'PHP 5.3', 'PHP 5.4', 'PHP 5.5', 'PHP 5.6', 'PHP 7.0', 'PHP 7.1'],
        'min_safe_version': 'PHP 7.4',
        'recommendation': 'Mettre à jour vers PHP 8.0+ ou dernière version stable'
    },
    'OpenSSL': {
        'old_versions': ['OpenSSL 0.9', 'OpenSSL 1.0.0', 'OpenSSL 1.0.1', 'OpenSSL 1.0.2'],
        'min_safe_version': 'OpenSSL 1.1.1',
        'recommendation': 'Mettre à jour vers OpenSSL 1.1.1l+ ou OpenSSL 3.0+'
    }
}

# Services non sécurisés par défaut (non chiffrés)
INSECURE_SERVICES = {
    23: 'Telnet - Non chiffré, doit être remplacé par SSH',
    21: 'FTP - Non chiffré, utiliser SFTP/FTPS',
    80: 'HTTP - Non chiffré, rediriger vers HTTPS',
    5900: 'VNC - Non chiffré par défaut, utiliser SSH tunnel',
    143: 'IMAP - Non chiffré, utiliser IMAPS (993)',
    110: 'POP3 - Non chiffré, utiliser POP3S (995)',
    25: 'SMTP - Peut être non chiffré, utiliser SMTPS (465) ou STARTTLS'
}

# Codes couleur ANSI
class Colors:
    RESET = '\033[0m'
    BOLD = '\033[1m'
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'

class NmapAutomation:
    def __init__(self, target: str, scan_type: str = 'normal', output_dir: str = 'reports'):
        self.target = target
        self.scan_type = scan_type
        self.output_dir = output_dir
        self.xml_file = os.path.join(output_dir, f'nmap_scan_{target.replace("/", "_")}.xml')
        self.ensure_output_dir()
        
    def ensure_output_dir(self):
        """Crée le répertoire de sortie s'il n'existe pas"""
        if not os.path.exists(self.output_dir):
            os.makedirs(self.output_dir)
    
    def check_nmap_installed(self) -> bool:
        """Vérifie si Nmap est installé"""
        try:
            subprocess.run(['nmap', '--version'], 
                         capture_output=True, 
                         check=True, 
                         timeout=5)
            return True
        except (subprocess.CalledProcessError, FileNotFoundError, subprocess.TimeoutExpired):
            return False
    
    def build_nmap_command(self) -> List[str]:
        """Construit la commande Nmap selon le type de scan"""
        base_cmd = ['nmap', '-sV', '-sC', '--script', 'vuln', '-oX', self.xml_file]
        
        scan_commands = {
            'quick': ['-F', '-T4'],  # Scan rapide (ports les plus communs)
            'normal': ['-p', '1-1000', '-T4'],  # Scan normal
            'comprehensive': ['-p-', '-T4'],  # Scan complet de tous les ports
            'stealth': ['-sS', '-p', '1-1000', '-T2'],  # Scan furtif (syn)
            'intense': ['-p-', '-T5', '--min-rate', '1000'],  # Scan intense
        }
        
        cmd = base_cmd + scan_commands.get(self.scan_type, scan_commands['normal'])
        cmd.append(self.target)
        
        return cmd
    
    def run_nmap_scan(self) -> bool:
        """Lance le scan Nmap"""
        if not self.check_nmap_installed():
            print(f"{Colors.RED}[!] Erreur: Nmap n'est pas installé{Colors.RESET}")
            print(f"{Colors.YELLOW}[!] Installez Nmap avec: brew install nmap (macOS) ou apt-get install nmap (Linux){Colors.RESET}")
            return False
        
        print(f"{Colors.CYAN}[*] Vérification de Nmap...{Colors.RESET}")
        print(f"{Colors.GREEN}[+] Nmap détecté{Colors.RESET}\n")
        
        cmd = self.build_nmap_command()
        
        print(f"{Colors.CYAN}[*] Démarrage du scan Nmap{Colors.RESET}")
        print(f"{Colors.CYAN}[*] Cible: {self.target}{Colors.RESET}")
        print(f"{Colors.CYAN}[*] Type de scan: {self.scan_type}{Colors.RESET}")
        print(f"{Colors.CYAN}[*] Fichier XML: {self.xml_file}{Colors.RESET}\n")
        
        print(f"{Colors.BLUE}Commande: {' '.join(cmd)}{Colors.RESET}\n")
        
        try:
            # Lance Nmap avec sortie en temps réel
            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                universal_newlines=True,
                bufsize=1
            )
            
            # Affiche la sortie en temps réel
            for line in process.stdout:
                print(line, end='', flush=True)
            
            process.wait()
            
            if process.returncode == 0:
                print(f"\n{Colors.GREEN}[+] Scan terminé avec succès{Colors.RESET}")
                return True
            else:
                print(f"\n{Colors.YELLOW}[!] Scan terminé avec le code de retour: {process.returncode}{Colors.RESET}")
                # Continue même si le code de retour n'est pas 0 (certains scans peuvent avoir des avertissements)
                return os.path.exists(self.xml_file)
                
        except KeyboardInterrupt:
            print(f"\n{Colors.YELLOW}[!] Scan interrompu par l'utilisateur{Colors.RESET}")
            return False
        except Exception as e:
            print(f"{Colors.RED}[!] Erreur lors du scan: {e}{Colors.RESET}")
            return False
    
    def parse_xml_results(self) -> Optional[Dict]:
        """Parse les résultats XML de Nmap"""
        if not os.path.exists(self.xml_file):
            print(f"{Colors.RED}[!] Erreur: Fichier XML introuvable: {self.xml_file}{Colors.RESET}")
            return None
        
        try:
            tree = ET.parse(self.xml_file)
            root = tree.getroot()
            
            results = {
                'target': self.target,
                'scan_info': {},
                'hosts': [],
                'scan_date': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            }
            
            # Informations de scan
            scan_info = root.find('scaninfo')
            if scan_info is not None:
                results['scan_info'] = {
                    'type': scan_info.get('type', 'unknown'),
                    'protocol': scan_info.get('protocol', 'unknown'),
                    'numservices': scan_info.get('numservices', '0')
                }
            
            # Parse les hôtes
            for host in root.findall('host'):
                host_data = {
                    'status': {},
                    'addresses': [],
                    'ports': [],
                    'os': None
                }
                
                # Statut de l'hôte
                status = host.find('status')
                if status is not None:
                    host_data['status'] = {
                        'state': status.get('state', 'unknown'),
                        'reason': status.get('reason', 'unknown')
                    }
                
                # Adresses
                for address in host.findall('address'):
                    host_data['addresses'].append({
                        'addr': address.get('addr'),
                        'addrtype': address.get('addrtype')
                    })
                
                # Système d'exploitation
                os_match = host.find('os/osmatch')
                if os_match is not None:
                    host_data['os'] = {
                        'name': os_match.get('name', 'Unknown'),
                        'accuracy': os_match.get('accuracy', '0')
                    }
                
                # Ports et services
                for port in host.findall('.//port'):
                    port_data = {
                        'portid': port.get('portid'),
                        'protocol': port.get('protocol'),
                        'state': {},
                        'service': {},
                        'scripts': []
                    }
                    
                    # État du port
                    state = port.find('state')
                    if state is not None:
                        port_data['state'] = {
                            'state': state.get('state'),
                            'reason': state.get('reason', ''),
                            'reason_ttl': state.get('reason_ttl', '0')
                        }
                    
                    # Service
                    service = port.find('service')
                    if service is not None:
                        port_data['service'] = {
                            'name': service.get('name', 'unknown'),
                            'product': service.get('product', ''),
                            'version': service.get('version', ''),
                            'extrainfo': service.get('extrainfo', ''),
                            'method': service.get('method', ''),
                            'conf': service.get('conf', '0')
                        }
                    
                    # Scripts NSE
                    for script in port.findall('script'):
                        script_data = {
                            'id': script.get('id', ''),
                            'output': script.get('output', '')
                        }
                        port_data['scripts'].append(script_data)
                    
                    host_data['ports'].append(port_data)
                
                results['hosts'].append(host_data)
            
            return results
            
        except ET.ParseError as e:
            print(f"{Colors.RED}[!] Erreur de parsing XML: {e}{Colors.RESET}")
            return None
        except Exception as e:
            print(f"{Colors.RED}[!] Erreur lors du parsing: {e}{Colors.RESET}")
            return None

class SecurityAnalyzer:
    def __init__(self, scan_results: Dict):
        self.scan_results = scan_results
        self.issues = {
            'critical': [],
            'high': [],
            'medium': [],
            'low': []
        }
    
    def analyze_service_version(self, port: Dict) -> List[Dict]:
        """Analyse la version du service pour détecter les vulnérabilités"""
        issues = []
        service = port.get('service', {})
        service_name = service.get('name', '').upper()
        product = service.get('product', '')
        version = service.get('version', '')
        extrainfo = service.get('extrainfo', '')
        
        full_version = f"{product} {version} {extrainfo}".strip()
        
        if not full_version:
            return issues
        
        # Vérifie chaque type de service
        for service_type, vuln_info in VULNERABLE_VERSIONS.items():
            if service_type.upper() in service_name or service_type.lower() in product.lower():
                # Vérifie si la version est obsolète
                for old_version in vuln_info['old_versions']:
                    if old_version.lower() in full_version.lower():
                        issues.append({
                            'severity': 'high',
                            'type': 'obsolescence',
                            'service': service_name,
                            'port': port.get('portid'),
                            'current_version': full_version,
                            'issue': f'Version obsolète détectée: {full_version}',
                            'recommendation': vuln_info['recommendation'],
                            'min_safe_version': vuln_info['min_safe_version']
                        })
                        break
        
        return issues
    
    def analyze_insecure_services(self, port: Dict) -> List[Dict]:
        """Détecte les services non sécurisés (non chiffrés)"""
        issues = []
        portid = int(port.get('portid', 0))
        service_name = port.get('service', {}).get('name', '').upper()
        
        if portid in INSECURE_SERVICES:
            issues.append({
                'severity': 'high' if portid in [23, 5900] else 'medium',
                'type': 'service_non_chiffre',
                'service': service_name,
                'port': str(portid),
                'issue': INSECURE_SERVICES[portid],
                'recommendation': 'Implémenter le chiffrement (TLS/SSL) ou remplacer par une alternative sécurisée'
            })
        
        return issues
    
    def analyze_configuration_issues(self, port: Dict) -> List[Dict]:
        """Détecte les problèmes de configuration"""
        issues = []
        service = port.get('service', {})
        service_name = service.get('name', '').upper()
        extrainfo = service.get('extrainfo', '').lower()
        scripts = port.get('scripts', [])
        
        # Vérifie les informations supplémentaires qui peuvent indiquer des problèmes
        if 'unencrypted' in extrainfo or 'cleartext' in extrainfo:
            issues.append({
                'severity': 'medium',
                'type': 'configuration',
                'service': service_name,
                'port': port.get('portid'),
                'issue': 'Service configuré en texte clair (non chiffré)',
                'recommendation': 'Activer le chiffrement TLS/SSL'
            })
        
        # Vérifie les scripts de vulnérabilité NSE
        for script in scripts:
            script_id = script.get('id', '').lower()
            script_output = script.get('output', '').lower()
            
            if 'vuln' in script_id or 'exploit' in script_id:
                if 'vulnerable' in script_output or 'exploitable' in script_output:
                    issues.append({
                        'severity': 'critical',
                        'type': 'vulnerabilite',
                        'service': service_name,
                        'port': port.get('portid'),
                        'issue': f'Vulnérabilité détectée par script NSE: {script_id}',
                        'details': script.get('output', ''),
                        'recommendation': 'Appliquer les correctifs de sécurité disponibles immédiatement'
                    })
        
        return issues
    
    def analyze(self) -> Dict:
        """Analyse complète des résultats du scan"""
        print(f"{Colors.CYAN}[*] Analyse de sécurité en cours...{Colors.RESET}\n")
        
        for host in self.scan_results.get('hosts', []):
            for port in host.get('ports', []):
                # Ne traite que les ports ouverts
                if port.get('state', {}).get('state') != 'open':
                    continue
                
                portid = port.get('portid')
                
                # Analyse de la version
                version_issues = self.analyze_service_version(port)
                self.issues['high'].extend([i for i in version_issues if i['severity'] == 'high'])
                self.issues['medium'].extend([i for i in version_issues if i['severity'] == 'medium'])
                
                # Analyse des services non sécurisés
                insecure_issues = self.analyze_insecure_services(port)
                for issue in insecure_issues:
                    if issue['severity'] == 'critical':
                        self.issues['critical'].append(issue)
                    elif issue['severity'] == 'high':
                        self.issues['high'].append(issue)
                    else:
                        self.issues['medium'].append(issue)
                
                # Analyse de la configuration
                config_issues = self.analyze_configuration_issues(port)
                self.issues['critical'].extend([i for i in config_issues if i['severity'] == 'critical'])
                self.issues['high'].extend([i for i in config_issues if i['severity'] == 'high'])
                self.issues['medium'].extend([i for i in config_issues if i['severity'] == 'medium'])
                self.issues['low'].extend([i for i in config_issues if i['severity'] == 'low'])
        
        # Statistiques
        total_issues = sum(len(issues) for issues in self.issues.values())
        print(f"{Colors.GREEN}[+] Analyse terminée: {total_issues} problèmes détectés{Colors.RESET}\n")
        
        return self.issues

class ReportGenerator:
    def __init__(self, scan_results: Dict, security_issues: Dict, output_dir: str = 'reports'):
        self.scan_results = scan_results
        self.security_issues = security_issues
        self.output_dir = output_dir
        self.target = scan_results.get('target', 'unknown')
        self.timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    
    def generate_txt_report(self) -> str:
        """Génère un rapport texte"""
        filename = os.path.join(self.output_dir, f'rapport_{self.target.replace("/", "_")}_{self.timestamp}.txt')
        
        with open(filename, 'w', encoding='utf-8') as f:
            f.write("=" * 80 + "\n")
            f.write(f"RAPPORT D'ANALYSE NMAP - {self.target}\n")
            f.write("=" * 80 + "\n\n")
            f.write(f"Date: {self.scan_results.get('scan_date', 'N/A')}\n")
            f.write(f"Cible: {self.target}\n\n")
            
            # Informations de scan
            scan_info = self.scan_results.get('scan_info', {})
            f.write("-" * 80 + "\n")
            f.write("INFORMATIONS DU SCAN\n")
            f.write("-" * 80 + "\n")
            f.write(f"Type: {scan_info.get('type', 'N/A')}\n")
            f.write(f"Protocole: {scan_info.get('protocol', 'N/A')}\n")
            f.write(f"Services: {scan_info.get('numservices', 'N/A')}\n\n")
            
            # Hôtes et ports
            f.write("=" * 80 + "\n")
            f.write("PORTS OUVERTS ET SERVICES\n")
            f.write("=" * 80 + "\n\n")
            
            for host in self.scan_results.get('hosts', []):
                for addr in host.get('addresses', []):
                    if addr.get('addrtype') == 'ipv4':
                        f.write(f"Hôte: {addr.get('addr')}\n")
                
                if host.get('os'):
                    os_info = host['os']
                    f.write(f"Système: {os_info.get('name', 'Unknown')} (Précision: {os_info.get('accuracy', '0')}%)\n")
                
                f.write("\nPorts ouverts:\n")
                f.write("-" * 80 + "\n")
                
                for port in host.get('ports', []):
                    if port.get('state', {}).get('state') == 'open':
                        portid = port.get('portid')
                        protocol = port.get('protocol')
                        service = port.get('service', {})
                        
                        f.write(f"Port {portid}/{protocol}\n")
                        f.write(f"  État: {port.get('state', {}).get('state', 'unknown')}\n")
                        f.write(f"  Service: {service.get('name', 'unknown')}\n")
                        
                        if service.get('product'):
                            f.write(f"  Produit: {service.get('product')}\n")
                        if service.get('version'):
                            f.write(f"  Version: {service.get('version')}\n")
                        if service.get('extrainfo'):
                            f.write(f"  Info: {service.get('extrainfo')}\n")
                        
                        # Scripts NSE
                        scripts = port.get('scripts', [])
                        if scripts:
                            f.write(f"  Scripts NSE:\n")
                            for script in scripts:
                                f.write(f"    - {script.get('id', 'unknown')}\n")
                                output = script.get('output', '').strip()
                                if output:
                                    for line in output.split('\n')[:3]:  # Premières 3 lignes
                                        f.write(f"      {line}\n")
                        
                        f.write("\n")
            
            # Analyse de sécurité
            f.write("=" * 80 + "\n")
            f.write("ANALYSE DE SÉCURITÉ\n")
            f.write("=" * 80 + "\n\n")
            
            total_critical = len(self.security_issues.get('critical', []))
            total_high = len(self.security_issues.get('high', []))
            total_medium = len(self.security_issues.get('medium', []))
            total_low = len(self.security_issues.get('low', []))
            
            f.write(f"CRITIQUE: {total_critical}\n")
            f.write(f"ÉLEVÉ:    {total_high}\n")
            f.write(f"MOYEN:    {total_medium}\n")
            f.write(f"FAIBLE:   {total_low}\n")
            f.write(f"TOTAL:    {total_critical + total_high + total_medium + total_low}\n\n")
            
            # Détails des problèmes
            for severity in ['critical', 'high', 'medium', 'low']:
                issues = self.security_issues.get(severity, [])
                if issues:
                    f.write("-" * 80 + "\n")
                    f.write(f"[{severity.upper()}]\n")
                    f.write("-" * 80 + "\n\n")
                    
                    for i, issue in enumerate(issues, 1):
                        f.write(f"{i}. Port {issue.get('port', 'N/A')} - {issue.get('service', 'Unknown')}\n")
                        f.write(f"   Type: {issue.get('type', 'unknown')}\n")
                        f.write(f"   Problème: {issue.get('issue', 'N/A')}\n")
                        
                        if issue.get('current_version'):
                            f.write(f"   Version actuelle: {issue.get('current_version')}\n")
                        if issue.get('min_safe_version'):
                            f.write(f"   Version minimale recommandée: {issue.get('min_safe_version')}\n")
                        if issue.get('details'):
                            f.write(f"   Détails: {issue.get('details')}\n")
                        
                        f.write(f"   Recommandation: {issue.get('recommendation', 'N/A')}\n")
                        f.write("\n")
            
            f.write("=" * 80 + "\n")
            f.write("FIN DU RAPPORT\n")
            f.write("=" * 80 + "\n")
        
        return filename
    
    def generate_json_report(self) -> str:
        """Génère un rapport JSON"""
        filename = os.path.join(self.output_dir, f'rapport_{self.target.replace("/", "_")}_{self.timestamp}.json')
        
        report = {
            'metadata': {
                'target': self.target,
                'scan_date': self.scan_results.get('scan_date'),
                'generation_date': datetime.now().isoformat(),
                'report_version': '1.0'
            },
            'scan_info': self.scan_results.get('scan_info', {}),
            'hosts': [],
            'security_analysis': {
                'summary': {
                    'critical': len(self.security_issues.get('critical', [])),
                    'high': len(self.security_issues.get('high', [])),
                    'medium': len(self.security_issues.get('medium', [])),
                    'low': len(self.security_issues.get('low', []))
                },
                'issues': self.security_issues
            }
        }
        
        # Ajoute les informations des hôtes
        for host in self.scan_results.get('hosts', []):
            host_data = {
                'status': host.get('status', {}),
                'addresses': host.get('addresses', []),
                'os': host.get('os'),
                'ports': []
            }
            
            for port in host.get('ports', []):
                if port.get('state', {}).get('state') == 'open':
                    host_data['ports'].append(port)
            
            if host_data['ports']:  # Ne garde que les hôtes avec des ports ouverts
                report['hosts'].append(host_data)
        
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        
        return filename
    
    def generate_console_summary(self):
        """Affiche un résumé dans la console"""
        print(f"\n{Colors.BOLD}{'='*80}{Colors.RESET}")
        print(f"{Colors.BOLD}RÉSUMÉ DE L'ANALYSE{Colors.RESET}")
        print(f"{Colors.BOLD}{'='*80}{Colors.RESET}\n")
        
        total_critical = len(self.security_issues.get('critical', []))
        total_high = len(self.security_issues.get('high', []))
        total_medium = len(self.security_issues.get('medium', []))
        total_low = len(self.security_issues.get('low', []))
        
        print(f"{Colors.RED}CRITIQUE: {total_critical}{Colors.RESET}")
        print(f"{Colors.YELLOW}ÉLEVÉ:    {total_high}{Colors.RESET}")
        print(f"{Colors.BLUE}MOYEN:    {total_medium}{Colors.RESET}")
        print(f"{Colors.GREEN}FAIBLE:   {total_low}{Colors.RESET}")
        print(f"{Colors.CYAN}TOTAL:    {total_critical + total_high + total_medium + total_low}{Colors.RESET}\n")
        
        # Affiche les problèmes critiques et élevés
        for severity in ['critical', 'high']:
            issues = self.security_issues.get(severity, [])
            if issues:
                color = Colors.RED if severity == 'critical' else Colors.YELLOW
                print(f"{color}{Colors.BOLD}[{severity.upper()}]{Colors.RESET}")
                for issue in issues[:5]:  # Affiche les 5 premiers
                    print(f"  Port {issue.get('port', 'N/A')} ({issue.get('service', 'Unknown')}): {issue.get('issue', 'N/A')}")
                if len(issues) > 5:
                    print(f"  ... et {len(issues) - 5} autres problèmes")
                print()

def main():
    parser = argparse.ArgumentParser(
        description='Automatisation Nmap + Analyse des Résultats',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples d'utilisation:
  python automatisation.py 192.168.1.1
  python automatisation.py scanme.nmap.org --scan-type quick
  python automatisation.py 192.168.1.1 --scan-type comprehensive --json-only
  python automatisation.py example.com --scan-type stealth --output-dir results
        """
    )
    
    parser.add_argument('target', help='Cible à scanner (IP ou domaine)')
    parser.add_argument('--scan-type', '-t', 
                       choices=['quick', 'normal', 'comprehensive', 'stealth', 'intense'],
                       default='normal',
                       help='Type de scan (défaut: normal)')
    parser.add_argument('--output-dir', '-o',
                       default='reports',
                       help='Répertoire de sortie (défaut: reports)')
    parser.add_argument('--json-only', action='store_true',
                       help='Générer uniquement le rapport JSON')
    parser.add_argument('--txt-only', action='store_true',
                       help='Générer uniquement le rapport TXT')
    parser.add_argument('--no-scan', action='store_true',
                       help='Analyser uniquement un fichier XML existant (utiliser --xml-file)')
    parser.add_argument('--xml-file', '-x',
                       help='Chemin vers un fichier XML Nmap existant à analyser')
    
    args = parser.parse_args()
    
    # Si analyse uniquement d'un XML existant
    if args.no_scan or args.xml_file:
        if args.xml_file:
            xml_file = args.xml_file
        else:
            # Cherche le fichier XML dans le répertoire de sortie
            xml_file = os.path.join(args.output_dir, f'nmap_scan_{args.target.replace("/", "_")}.xml')
        
        if not os.path.exists(xml_file):
            print(f"{Colors.RED}[!] Erreur: Fichier XML introuvable: {xml_file}{Colors.RESET}")
            sys.exit(1)
        
        print(f"{Colors.CYAN}[*] Analyse du fichier XML existant: {xml_file}{Colors.RESET}\n")
        nmap = NmapAutomation(args.target, args.scan_type, args.output_dir)
        nmap.xml_file = xml_file
    else:
        # Lance le scan Nmap
        nmap = NmapAutomation(args.target, args.scan_type, args.output_dir)
        
        if not nmap.run_nmap_scan():
            print(f"{Colors.RED}[!] Échec du scan Nmap{Colors.RESET}")
            sys.exit(1)
    
    # Parse les résultats
    print(f"\n{Colors.CYAN}[*] Analyse des résultats XML...{Colors.RESET}\n")
    scan_results = nmap.parse_xml_results()
    
    if not scan_results:
        print(f"{Colors.RED}[!] Impossible de parser les résultats XML{Colors.RESET}")
        sys.exit(1)
    
    # Analyse de sécurité
    analyzer = SecurityAnalyzer(scan_results)
    security_issues = analyzer.analyze()
    
    # Génère les rapports
    report_gen = ReportGenerator(scan_results, security_issues, args.output_dir)
    report_gen.generate_console_summary()
    
    # Génère les fichiers de rapport
    if not args.json_only:
        txt_file = report_gen.generate_txt_report()
        print(f"{Colors.GREEN}[+] Rapport TXT généré: {txt_file}{Colors.RESET}")
    
    if not args.txt_only:
        json_file = report_gen.generate_json_report()
        print(f"{Colors.GREEN}[+] Rapport JSON généré: {json_file}{Colors.RESET}")
    
    print(f"\n{Colors.GREEN}[+] Analyse terminée avec succès{Colors.RESET}\n")

if __name__ == '__main__':
    main()

