#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import socket
import requests
import ipaddress
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import warnings
import sys
import time
import os
warnings.filterwarnings('ignore')

# ==================== CONFIG ====================
SIGNATURES = {
    '🔥 Cowrie': {'ports': [22, 2222], 'banner': 'SSH-2.0-OpenSSH_6.0p1 Debian'},
    '🔥 Dionaea': {'ports': [21, 23, 80, 135, 443, 445, 1433, 3306, 5060], 'banner': 'dionaea'},
    '🔥 Glastopf': {'ports': [80, 8080, 8888], 'banner': 'Glastopf'},
    '🔥 Wordpot': {'ports': [80, 443], 'banner': 'wp-content'},
    '🔥 Conpot': {'ports': [102, 502, 161], 'banner': 'Conpot'},
    '🔥 Kippo': {'ports': [22, 2222, 22222], 'banner': 'SSH-2.0-OpenSSH_4.3'},
    '🔥 Honeytrap': {'ports': [21, 23, 80, 443, 8080], 'banner': 'Honeytrap'},
    '🔥 Snare': {'ports': [80, 443, 8080], 'banner': 'Snare'},
    '🔥 Tanner': {'ports': [80, 8080, 8090], 'banner': 'Tanner'},
    '🔥 Elasticpot': {'ports': [9200, 9300], 'banner': 'ElasticPot'},
    '🔥 Mailoney': {'ports': [25, 110, 143, 587], 'banner': 'Mailoney'},
    '🔥 RDPY': {'ports': [3389], 'banner': 'RDPy'},
    '🔥 Shockpot': {'ports': [80, 8080], 'banner': 'shellshock'},
    '🔥 MySQL-HP': {'ports': [3306, 3307], 'banner': 'MySQL 5.'},
}

PORTS = [21,22,23,25,80,110,135,143,161,443,445,502,587,102,3306,3389,5060,5432,6379,8080,8090,8888,9200,9300,27017]
BLACKLIST = {'185.130.5.133', '94.102.61.78', '45.155.205.233', '31.184.194.0/24', '91.219.236.0/24'}

# ==================== ANIMATION ====================
def spinner(seconds):
    chars = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    for i in range(seconds*10):
        sys.stdout.write(f'\r{chars[i % len(chars)]} Scan en cours...')
        sys.stdout.flush()
        time.sleep(0.1)
    sys.stdout.write('\r' + ' ' * 50 + '\r')

# ==================== DETECTOR ====================
class HoneyPotDetector:
    def scan(self, target):
        result = {'target': target, 'honeypots': [], 'ports': [], 'risk': 0, 'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
        
        try:
            ip = socket.gethostbyname(target.split('://')[-1].split('/')[0])
            result['ip'] = ip
            
            # Blacklist check
            for bad in BLACKLIST:
                if '/' in bad:
                    if ipaddress.ip_address(ip) in ipaddress.ip_network(bad):
                        result['honeypots'].append('🚫 BLACKLISTED')
                        result['risk'] = 100
                        return result
                elif ip == bad:
                    result['honeypots'].append('🚫 BLACKLISTED')
                    result['risk'] = 100
                    return result
            
            # Port scan
            def check_port(port):
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(0.2)
                    if sock.connect_ex((ip, port)) == 0:
                        try:
                            sock.send(b'\n')
                            banner = sock.recv(256).decode(errors='ignore').strip()
                        except:
                            banner = ''
                        sock.close()
                        return port, banner
                except:
                    pass
                return None
            
            with ThreadPoolExecutor(max_workers=30) as ex:
                for res in ex.map(check_port, PORTS):
                    if res:
                        port, banner = res
                        result['ports'].append(port)
                        
                        # Match signatures
                        for name, hp in SIGNATURES.items():
                            if port in hp['ports']:
                                if hp['banner'].lower() in banner.lower():
                                    result['honeypots'].append(name)
                                    result['risk'] += 25
                                elif len(result['ports']) >= 3 and sum(p in hp['ports'] for p in result['ports']) >= 2:
                                    result['honeypots'].append(f'⚠️ Possible {name.split()[1]}')
                                    result['risk'] += 10
            
            # HTTP check
            if 80 in result['ports'] or 443 in result['ports']:
                try:
                    url = f"http://{ip}"
                    r = requests.get(url, timeout=1, verify=False, headers={'User-Agent': 'Mozilla/5.0'})
                    for name, hp in SIGNATURES.items():
                        if hp['banner'].lower() in r.text.lower():
                            result['honeypots'].append(name)
                            result['risk'] += 20
                except:
                    pass
            
        except Exception as e:
            result['error'] = str(e)
        
        return result

# ==================== EXPORT TXT ====================
def export_txt(results, filename=None):
    if filename is None:
        filename = f"honeypot_scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    
    with open(filename, 'w', encoding='utf-8') as f:
        f.write("=" * 80 + "\n")
        f.write("HONEYPOT DETECTOR - RAPPORT D'ANALYSE\n")
        f.write(f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Cibles analysées: {len(results)}\n")
        f.write("=" * 80 + "\n\n")
        
        # Statistiques
        honeypots = [r for r in results if r['risk'] >= 60]
        suspects = [r for r in results if 25 <= r['risk'] < 60]
        sains = [r for r in results if r['risk'] < 25]
        
        f.write("📊 RÉSUMÉ GLOBAL\n")
        f.write("-" * 40 + "\n")
        f.write(f"🔴 Honeypots confirmés: {len(honeypots)}\n")
        f.write(f"🟠 Suspects: {len(suspects)}\n")
        f.write(f"🟢 Sains: {len(sains)}\n\n")
        
        # Détails
        f.write("📋 DÉTAIL PAR CIBLE\n")
        f.write("-" * 40 + "\n")
        
        for r in sorted(results, key=lambda x: x['risk'], reverse=True):
            if r['risk'] >= 60:
                status = "🔴 HONEYPOT"
            elif r['risk'] >= 25:
                status = "🟠 SUSPECT"
            else:
                status = "🟢 SAIN"
            
            f.write(f"\n[{status}] {r['target']}\n")
            f.write(f"   IP: {r.get('ip', 'N/A')}\n")
            f.write(f"   Risque: {r['risk']}%\n")
            if r['ports']:
                f.write(f"   Ports: {', '.join(map(str, sorted(r['ports'])))}\n")
            if r['honeypots']:
                f.write("   Détections:\n")
                for hp in r['honeypots']:
                    f.write(f"     • {hp}\n")
            if 'error' in r:
                f.write(f"   Erreur: {r['error']}\n")
        
        f.write("\n" + "=" * 80 + "\n")
        f.write("FIN DU RAPPORT\n")
        f.write("=" * 80 + "\n")
    
    print(f"\n\033[92m✅ Rapport exporté: {filename}\033[0m")
    return filename

# ==================== AFFICHAGE ====================
def print_header():
    print("\033[95m" + "╔══════════════════════════════════════════════════════════════╗")
    print("║                                                              ║")
    print("║    ██╗  ██╗ ██████╗ ███╗   ██╗███████╗██╗   ██╗██████╗      ║")
    print("║    ██║  ██║██╔═══██╗████╗  ██║██╔════╝╚██╗ ██╔╝██╔══██╗     ║")
    print("║    ███████║██║   ██║██╔██╗ ██║█████╗   ╚████╔╝ ██████╔╝     ║")
    print("║    ██╔══██║██║   ██║██║╚██╗██║██╔══╝    ╚██╔╝  ██╔═══╝      ║")
    print("║    ██║  ██║╚██████╔╝██║ ╚████║███████╗   ██║   ██║          ║")
    print("║    ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═╝          ║")
    print("║                                                              ║")
    print("║              ██████╗ ███████╗████████╗                      ║")
    print("║              ██╔══██╗██╔════╝╚══██╔══╝                      ║")
    print("║              ██║  ██║█████╗     ██║                         ║")
    print("║              ██║  ██║██╔══╝     ██║                         ║")
    print("║              ██████╔╝███████╗   ██║                         ║")
    print("║              ╚═════╝ ╚══════╝   ╚═╝                         ║")
    print("║                                                              ║")
    print("╚══════════════════════════════════════════════════════════════╝\033[0m")

def print_menu():
    print("\033[96m" + "╭" + "─" * 50 + "╮")
    print("│" + " " * 50 + "│")
    print("│  [1] 🎯  Analyser une cible unique           │")
    print("│  [2] 📋  Analyser une liste depuis fichier   │")
    print("│  [3] 🌐  Scanner une plage réseau           │")
    print("│  [4] 💾  Exporter les résultats              │")
    print("│  [5] 🚪  Quitter                             │")
    print("│" + " " * 50 + "│")
    print("╰" + "─" * 50 + "╯\033[0m")

def print_result(result):
    print("\n" + "╭" + "─" * 60 + "╮")
    
    # Status avec couleur
    if result['risk'] >= 60:
        status = "🔴 HONEYPOT CONFIRMÉ"
        color = "\033[91m"
    elif result['risk'] >= 25:
        status = "🟠 SUSPECT"
        color = "\033[93m"
    else:
        status = "🟢 SAIN"
        color = "\033[92m"
    
    print(f"│ {color}{status:<20}\033[0m        Risque: {result['risk']:2d}%        │")
    print("├" + "─" * 60 + "┤")
    print(f"│  📌 Cible: {result['target'][:48]:<48} │")
    
    if 'ip' in result:
        print(f"│  🌍 IP: {result['ip']:<53} │")
    
    if result['ports']:
        ports_str = ', '.join(map(str, sorted(result['ports'])))
        print(f"│  🔌 Ports: {ports_str:<50} │")
    
    if result['honeypots']:
        print("├" + "─" * 60 + "┤")
        print("│  🚨 DÉTECTIONS:                                   │")
        for hp in result['honeypots']:
            print(f"│    • {hp:<54} │")
    
    print("╰" + "─" * 60 + "╯")

def print_summary(results):
    print("\n" + "╔" + "═" * 60 + "╗")
    print("║" + " " * 60 + "║")
    print("║" + "📊 RÉSUMÉ DES ANALYSES".center(60) + "║")
    print("║" + " " * 60 + "║")
    print("╠" + "═" * 60 + "╣")
    
    honeypots = [r for r in results if r['risk'] >= 60]
    suspects = [r for r in results if 25 <= r['risk'] < 60]
    sains = [r for r in results if r['risk'] < 25]
    
    print(f"║  🔴 Honeypots confirmés: {len(honeypots):2d}                                 ║")
    for h in honeypots:
        print(f"║     └─ {h['target'][:38]:<38} ({h['risk']}%)          ║")
    
    print(f"║  🟠 Suspects: {len(suspects):2d}                                      ║")
    for s in suspects:
        print(f"║     └─ {s['target'][:38]:<38} ({s['risk']}%)          ║")
    
    print(f"║  🟢 Sains: {len(sains):2d}                                        ║")
    print("╚" + "═" * 60 + "╝")

# ==================== MAIN ====================
def main():
    print_header()
    detector = HoneyPotDetector()
    last_results = []
    
    while True:
        print_menu()
        choix = input("\033[93m👉 Votre choix [1-5]: \033[0m").strip()
        
        if choix == "1":
            target = input("\033[96m🎯 Cible (IP ou URL): \033[0m").strip()
            print("\n" + "⏳" * 30)
            spinner(1)
            result = detector.scan(target)
            last_results = [result]
            print_result(result)
            
            # Option d'export après scan unique
            if input("\n\033[93m💾 Exporter ce résultat? (o/n): \033[0m").lower() == 'o':
                export_txt(last_results)
            
        elif choix == "2":
            fichier = input("\033[96m📁 Fichier liste: \033[0m").strip()
            try:
                with open(fichier, 'r') as f:
                    cibles = [l.strip() for l in f if l.strip() and not l.startswith('#')]
                
                print(f"\n⏳ Scan de {len(cibles)} cibles...")
                last_results = []
                for i, cible in enumerate(cibles, 1):
                    print(f"\r   Progression: [{i}/{len(cibles)}] {cible[:30]:<30}", end='')
                    last_results.append(detector.scan(cible))
                print()
                print_summary(last_results)
                
            except Exception as e:
                print(f"\033[91m❌ Erreur: {e}\033[0m")
        
        elif choix == "3":
            cidr = input("\033[96m🌐 Plage réseau (ex: 192.168.1.0/24): \033[0m").strip()
            try:
                network = ipaddress.ip_network(cidr, strict=False)
                cibles = [str(ip) for ip in list(network.hosts())[:100]]
                print(f"\n⏳ Scan de {len(cibles)} hôtes...")
                
                last_results = []
                for i, cible in enumerate(cibles, 1):
                    print(f"\r   Scan réseau: [{i}/{len(cibles)}] {cible:<15}", end='')
                    last_results.append(detector.scan(cible))
                print()
                print_summary(last_results)
                
            except Exception as e:
                print(f"\033[91m❌ Erreur: {e}\033[0m")
        
        elif choix == "4":
            if last_results:
                filename = export_txt(last_results)
                print(f"\033[92m✅ Fichier sauvegardé: {filename}\033[0m")
            else:
                print("\033[93m⚠️ Aucun résultat à exporter. Faites d'abord une analyse.\033[0m")
        
        elif choix == "5":
            # Export auto avant de quitter si des résultats existent
            if last_results and input("\n\033[93m💾 Exporter avant de quitter? (o/n): \033[0m").lower() == 'o':
                export_txt(last_results)
            
            print("\033[95m")
            print("╔══════════════════════════════════════════════════════════════╗")
            print("║                                                              ║")
            print("║     👋 Merci d'avoir utilisé HoneyPot Detector !            ║")
            print("║              À bientôt pour de nouvelles analyses           ║")
            print("║                                                              ║")
            print("╚══════════════════════════════════════════════════════════════╝")
            print("\033[0m")
            break

if __name__ == "__main__":
    main()