import os
import pyzipper

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SAMPLES_DIR = os.path.join(BASE_DIR, "..", "samples")

ZIP_PASSWORD = b"infected"

def extract_zip(zip_path):
    try:
        with pyzipper.AESZipFile(zip_path) as zipf:
            zipf.pwd = ZIP_PASSWORD
            zipf.extractall(path=SAMPLES_DIR)
        print(f"[+] Extraído: {os.path.basename(zip_path)}")
        return True
    except RuntimeError as e:
        print(f"[!] Error de contraseña en: {zip_path} ({e})")
    except Exception as e:
        print(f"[!] Error extrayendo {zip_path}: {e}")
    return False

def main():
    print("[*] Buscando archivos .zip en carpeta de muestras...")
    for filename in os.listdir(SAMPLES_DIR):
        if filename.endswith(".zip"):
            zip_path = os.path.join(SAMPLES_DIR, filename)
            extracted_file = filename.replace(".zip", ".exe")
            extracted_path = os.path.join(SAMPLES_DIR, extracted_file)

            if os.path.exists(extracted_path):
                print(f"[-] Ya extraído: {extracted_file}, se omite.")
                continue

            extract_zip(zip_path)

if __name__ == "__main__":
    main()
