import os
import time
import yara
import shutil
import json
import requests
import socket
from datetime import datetime, timezone

AGENT_NAME = socket.gethostname()
HTTP_ENDPOINT_URL = "http://localhost:8080/"

# Rutas
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SCAN_FOLDER = os.path.join(BASE_DIR, "..", "samples")
QUARANTINE_FOLDER = os.path.join(SCAN_FOLDER, "quarantine")
YARA_RULES_FOLDER = os.path.join(BASE_DIR, "..", "signatures")

# Crear carpeta de cuarentena si no existe
os.makedirs(QUARANTINE_FOLDER, exist_ok=True)

def load_yara_rules():
    rule_path = os.path.join(YARA_RULES_FOLDER, "malware_rule.yar")
    print("Cargando reglas YARA:", rule_path)
    return yara.compile(filepath=rule_path)

def move_to_quarantine(filepath):
    filename = os.path.basename(filepath)
    new_path = os.path.join(QUARANTINE_FOLDER, filename)
    shutil.move(filepath, new_path)
    return new_path

def send_to_elastic(report):
    try:
        res = requests.post(HTTP_ENDPOINT_URL, json=report, timeout=5)
        if res.status_code == 200:
            print(f"[✓] Reporte enviado a Elastic: {report['file_path']}")
        else:
            print(f"[x] Error al enviar: {res.status_code}")
    except Exception as e:
        print(f"[x] Error de conexión: {e}")

def scan_files(rules):
    reports = []
    for root, _, files in os.walk(SCAN_FOLDER):
        for filename in files:
            filepath = os.path.join(root, filename)
            try:
                matches = rules.match(filepath)
                signature = str(matches[0]) if matches else None
                quarantined = False

                if matches:
                    move_to_quarantine(filepath)
                    quarantined = True

                report = {
                    "@timestamp": datetime.now(timezone.utc).isoformat(),
                    "host_name": AGENT_NAME,
                    "file_path": filepath,
                    "threat_detected": bool(matches),
                    "threat_name": signature if signature else "None",
                    "quarantined": quarantined
                }

                send_to_elastic(report)
            except Exception as e:
                print(f"[!] Error escaneando {filepath}: {e}")
    return reports

if __name__ == "__main__":
    rules = load_yara_rules()
    while True:
        print("[*] Escaneando archivos...")
        scan_files(rules)
        print("[*] Esperando 30 segundos...\n")
        time.sleep(60)
