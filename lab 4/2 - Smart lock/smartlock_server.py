"""server tcp:9101 per lo smartlock, risponde al challenge col frame xorato con la chiave"""

import argparse
import socket
import struct
import zlib

KEY = bytes.fromhex("5f8fa92578f255e2aafe0c")
CHALLENGE_HANDLE = 0x0030
COMMAND_HANDLE = 0x0033
LAST_SEEN_COUNTER = 738

def build_frame(opcode: int, counter: int, challenge: bytes) -> bytes:
    """costruisce il frame da 11 byte e lo xorra con la chiave"""
    if len(challenge) != 4:
        raise ValueError(f"Expected 4-byte challenge, got {len(challenge)} bytes")
    body = struct.pack("<BH", opcode, counter) + challenge
    crc = zlib.crc32(body) & 0xFFFFFFFF
    plaintext = body + struct.pack("<I", crc)
    return bytes(a ^ b for a, b in zip(plaintext, KEY))

def decode_frame(frame: bytes) -> tuple[int, int, bytes, bool]:
    """decodifica un frame da 11 byte e verifica il crc"""
    if len(frame) != 11:
        raise ValueError(f"Expected 11-byte frame, got {len(frame)} bytes")
    plaintext = bytes(a ^ b for a, b in zip(frame, KEY))
    opcode, counter = struct.unpack("<BH", plaintext[:3])
    challenge = plaintext[3:7]
    (crc_recv,) = struct.unpack("<I", plaintext[7:11])
    crc_calc = zlib.crc32(plaintext[:7]) & 0xFFFFFFFF
    return opcode, counter, challenge, crc_recv == crc_calc

def serve(host: str, port: int, opcode: int, start_counter: int) -> None:
    """si mette in ascolto e risponde ai challenge"""
    counter = start_counter
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(5)
        print(f"in ascolto su {host}:{port} (opcode=0x{opcode:02x}, prox counter={counter})")

        while True:
            conn, addr = srv.accept()
            with conn:
                print(f"\nconnessione da {addr[0]}:{addr[1]}")
                reader = conn.makefile("r", encoding="utf-8", errors="replace")
                line = reader.readline()
                if not line:
                    print("connessione vuota, chiudo")
                    continue
                line = line.strip()
                print(f"ricevo: {line}")

                parts = line.split()
                if len(parts) != 3 or parts[0] != "NOTIFY":
                    print("messaggio non riconosciuto, passo oltre")
                    continue

                challenge = bytes.fromhex(parts[2])
                frame = build_frame(opcode, counter, challenge)
                counter += 1

                cmd = f"WRITE 0x{COMMAND_HANDLE:04x} {frame.hex()}\n"
                conn.sendall(cmd.encode("ascii"))
                print(f"mando: {cmd.strip()}")

                for reply in reader:
                    reply = reply.strip()
                    if not reply:
                        continue
                    print(f"risponde: {reply}")
                    rparts = reply.split()
                    if len(rparts) == 3 and rparts[0] == "NOTIFY":
                        try:
                            st, cnt, _, ok = decode_frame(bytes.fromhex(rparts[2]))
                            print(f"   decodificato: status=0x{st:02x} counter={cnt} crc_ok={ok}")
                        except ValueError:
                            pass

def main() -> None:
    parser = argparse.ArgumentParser(description="SmartLock-0E9D BLE-over-TCP responder")
    parser.add_argument("--host", default="0.0.0.0", help="Bind address (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=9101, help="TCP port (default: 9101)")
    parser.add_argument(
        "--opcode",
        type=lambda s: int(s, 0),
        default=0x01,
        help="Command opcode: 0x01 or 0x02 (default: 0x01)",
    )
    parser.add_argument(
        "--counter",
        type=int,
        default=LAST_SEEN_COUNTER + 1,
        help=f"Initial counter value (default: {LAST_SEEN_COUNTER + 1})",
    )
    args = parser.parse_args()
    serve(args.host, args.port, args.opcode, args.counter)

if __name__ == "__main__":
    main()
