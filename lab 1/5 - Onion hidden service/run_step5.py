"""fa partire tor col torrc, aspetta il bootstrap, legge l'onion address e avvia i server"""

import os
import subprocess
import sys
import threading
import time

QUI = os.path.dirname(os.path.abspath(__file__))
TORRC = os.path.join(QUI, "tor-data", "torrc")
HS_DIR = os.path.join(QUI, "tor-data", "hidden_service")
HOSTNAME_FILE = os.path.join(HS_DIR, "hostname")

DEFAULT_TOR = os.path.join(QUI, "tor", "tor", "tor.exe")

if __name__ == "__main__" and len(sys.argv) > 2 and sys.argv[1] == "--tor":
    TOR_EXE = sys.argv[2]
else:
    TOR_EXE = os.environ.get("TOR_EXE") or DEFAULT_TOR

if not os.path.exists(TOR_EXE):
    import shutil
    TOR_EXE = shutil.which("tor") or TOR_EXE

if not os.path.exists(TOR_EXE):
    print(f"tor non trovato ({TOR_EXE}). passalo con --tor <percorso> o imposta TOR_EXE")
    sys.exit(1)

def main():
    print(f"avvio tor con {TORRC}")

    tor_proc = subprocess.Popen(
        [TOR_EXE, "-f", TORRC],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )

    bootstrapped = False
    onion_address = None

    try:
        for line in tor_proc.stdout:
            riga = line.strip()
            print(f"[tor] {riga}")
            if "Bootstrapped 100%" in riga:
                bootstrapped = True
                break

        if not bootstrapped:
            print("tor non è arrivato al 100% del bootstrap, proseguo lo stesso")

        time.sleep(1)
        if os.path.exists(HOSTNAME_FILE):
            with open(HOSTNAME_FILE, "r") as f:
                onion_address = f.read().strip()

        print(f"\nonion address: {onion_address}")
        if onion_address:
            with open(os.path.join(QUI, "onion_address.txt"), "w") as f:
                f.write(onion_address + "\n")
            print(f"(anche in {os.path.join(QUI, 'onion_address.txt')})")
        print("\n")

        print("avvio onion_server (backend 8081 + vpn 8090)")
        import onion_server

    except KeyboardInterrupt:
        print("\nctrl+c, esco")
    finally:
        tor_proc.terminate()
        try:
            tor_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            tor_proc.kill()
        print("tor chiuso")

if __name__ == "__main__":
    main()
