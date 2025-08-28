import win32evtlog
import requests
import json
import socket
import time
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

SERVER_URL = "https://localhost:5000"
LOG_TYPE = "Microsoft-Windows-Sysmon/Operational"

def read_sysmon_events():
    server = 'localhost'
    log_type = LOG_TYPE
    hand = win32evtlog.OpenEventLog(server, log_type)
    flags = win32evtlog.EVENTLOG_BACKWARDS_READ|win32evtlog.EVENTLOG_SEQUENTIAL_READ
    events = []
    total = 0

    while True:
        records = win32evtlog.ReadEventLog(hand, flags, 0)
        if not records:
            break
        for event in records:
            total += 1
            try:
                evt_dict = {
                    'hostname': socket.gethostname(),
                    'event_id': event.EventID,
                    'time_generated': event.TimeGenerated.Format(),
                    'source': event.SourceName,
                    'computer_name': event.ComputerName,
                }
                events.append(evt_dict)
                if total >= 50:  # Solo enviamos un batch de 50 eventos para no saturar
                    return events
            except Exception as e:
                print("Error procesando evento:", e)
    return events

def send_sysmon_reports(events):
    for event in events:
        try:
            res = requests.post(f"{SERVER_URL}/sysmon_event", json=event, verify=False)
            if res.status_code == 201:
                print(f"[+] Evento enviado: {event['event_id']}")
            else:
                print(f"[-] Fallo al enviar evento: {res.status_code}")
        except Exception as e:
            print(f"[-] Error enviando evento: {e}")

if __name__ == "__main__":
    while True:
        print("[*] Extrayendo eventos Sysmon...")
        sysmon_events = read_sysmon_events()
        send_sysmon_reports(sysmon_events)
        print("[*] Esperando 60 segundos...")
        time.sleep(60)