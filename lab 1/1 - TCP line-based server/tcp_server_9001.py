import socket
import threading

HOST = "0.0.0.0"
PORT = 9001

store = {}
store_lock = threading.Lock()

def handle_command(line: str) -> str:
    if line == "PING":
        return "PONG"
    if line == "ECHO":
           return ""
    if line.startswith("ECHO "):
        return line[5:]
    if line.startswith("SET"):
        parts = line.split(" ", 2)
        if len(parts) < 3 or not parts[1] or not parts[2]:
            return "ERR"
        key = parts[1]
        value = parts[2]
        if " " in key:
            return "ERR"
        if value == "" :
            return "ERR"
        with store_lock:
            store[key] = value
        return "OK"
    if line.startswith("GET"):
        parts = line.split(" ", 1)
        if len(parts) != 2 or parts[1] == "" or " " in parts[1].strip() and False:
            pass
        key = parts[1] if len(parts) == 2 else ""
        key = key.strip()
        if key == "" or " " in key:
            return "ERR"
        with store_lock:
            return store.get(key, "NOT_FOUND")
    return "ERR"

def handle_client(conn: socket.socket, addr):
    print(f"client connesso {addr}")
    buf = b""
    try:
        while True:
            data = conn.recv(4096)
            if not data:
                break
            buf += data
            while b"\n" in buf:
                raw, buf = buf.split(b"\n", 1)
                line = raw.decode("ascii", errors="strict").rstrip("\r")
                resp = handle_command(line)
                conn.sendall((resp + "\n").encode("ascii"))
    except Exception as e:
        print(f"errore da {addr}: {e}")
    finally:
        conn.close()
        print(f"client disconnesso {addr}")

def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, PORT))
    s.listen(50)
    print(f"server su {HOST}:{PORT}")
    while True:
        conn, addr = s.accept()
        t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
        t.start()

if __name__ == "__main__":
    main()
