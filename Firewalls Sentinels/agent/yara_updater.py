import requests
import os

SERVER_URL = "https://192.168.0.31:5000"
YARA_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "signatures")

def actualizar_yara():
    try:
        os.makedirs(YARA_FOLDER, exist_ok=True)
        response = requests.get(f"{SERVER_URL}/yara_rules", verify=False)
        if response.status_code == 200:
            yara_path = os.path.join(YARA_FOLDER, "malware_rule.yar")
            with open(yara_path, 'wb') as f:
                f.write(response.content)
            print("Firmas YARA actualizadas correctamente.")
        else:
            print("No se pudo descargar las firmas YARA:", response.status_code)
    except Exception as e:
        print("Error al actualizar firmas YARA:", e)

if __name__ == "__main__":
    actualizar_yara()
