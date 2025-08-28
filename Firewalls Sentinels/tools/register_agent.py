import requests
import getpass
import urllib3

# Desactivar warnings de certificado autosignado
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

SERVER_URL = "https://192.168.0.31:5000"

def registrar_agente(hostname, username, password):
    # Login primero
    login_data = {
        "username": username,
        "password": password
    }
    session = requests.Session()
    response = session.post(f"{SERVER_URL}/login", data=login_data, verify=False)

    if response.status_code != 200 and response.status_code != 302:
        print("Error al iniciar sesión en el servidor.")
        return

    # Registro de agente
    data = {
        "hostname": hostname
    }
    res = session.post(f"{SERVER_URL}/register_agent", json=data, verify=False)
    if res.status_code == 201:
        resultado = res.json()
        print("Agente registrado exitosamente:")
        print("Hostname:", resultado['hostname'])
        print("API-KEY:", resultado['api_key'])
    else:
        print("Error al registrar agente:", res.text)

if __name__ == "__main__":
    hostname = input("Ingresa el hostname del nuevo agente: ")
    username = input("Usuario admin: ")
    password = getpass.getpass("Contraseña: ")

    registrar_agente(hostname, username, password)
