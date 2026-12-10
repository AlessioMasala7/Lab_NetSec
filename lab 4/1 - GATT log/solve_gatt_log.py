"""solver del lab 4 step 1, legge il pcap ble e ricostruisce la notifica del sensore"""

from pathlib import Path
import re
import struct
import uuid

ADV_ACCESS_ADDRESS = 0x8E89BED6
TARGET_DEVICE_NAME = "ENV-MeetingRoom"
LOG_DATA_UUID = uuid.UUID("6e400001-b5a3-f393-e0a9-e50e24dc4179")

def format_mac(raw: bytes) -> str:
    """mac da 6 byte little-endian in aa:bb:cc:dd:ee:ff"""
    return ":".join(f"{b:02x}" for b in raw[::-1])

def extract_device_name(adv_data: bytes) -> str | None:
    """nome del device dagli AD structures"""
    i = 0
    while i < len(adv_data):
        length = adv_data[i]
        if length == 0 or i + 1 + length > len(adv_data):
            break
        ad_type = adv_data[i + 1]
        ad_value = adv_data[i + 2 : i + 1 + length]
        if ad_type in (0x08, 0x09):
            return ad_value.decode("utf-8", errors="replace")
        i += 1 + length
    return None

def iter_pcap_packets(pcap_path: Path):
    """yield dei pacchetti raw dal pcap"""
    with pcap_path.open("rb") as f:
        global_header = f.read(24)
        if len(global_header) < 24:
            raise ValueError("Invalid pcap file: truncated global header")
        while True:
            pkt_header = f.read(16)
            if not pkt_header or len(pkt_header) < 16:
                break
            _, _, incl_len, _ = struct.unpack("<IIII", pkt_header)
            data = f.read(incl_len)
            if len(data) < incl_len:
                break
            yield data

def find_target_connection(pcap_path: Path, device_name: str) -> tuple[str, int]:
    """mac e access address della connessione del sensore target"""
    adv_devices: dict[str, str] = {}
    connections: list[tuple[str, int]] = []

    for pkt in iter_pcap_packets(pcap_path):
        if len(pkt) < 16:
            continue
        (access_addr,) = struct.unpack("<I", pkt[10:14])
        if access_addr != ADV_ACCESS_ADDRESS:
            continue

        pdu_type = pkt[14] & 0x0F
        pdu_len = pkt[15]
        payload = pkt[16 : 16 + pdu_len]

        if pdu_type == 0 and len(payload) >= 6:
            adva = format_mac(payload[:6])
            name = extract_device_name(payload[6:])
            if name:
                adv_devices[adva] = name
        elif pdu_type == 5 and len(payload) >= 16:
            adva = format_mac(payload[6:12])
            (conn_aa,) = struct.unpack("<I", payload[12:16])
            connections.append((adva, conn_aa))

    for adva, conn_aa in connections:
        if adv_devices.get(adva) == device_name:
            return adva, conn_aa

    raise RuntimeError(f"Connection for {device_name!r} not found")

def extract_gatt_log(pcap_path: Path, conn_aa: int, char_uuid: uuid.UUID) -> tuple[int, str]:
    """trova l'handle della characteristic e riassembla le notifiche"""
    char_uuid_le = char_uuid.bytes[::-1]
    target_handle: int | None = None
    chunks: dict[int, str] = {}

    for pkt in iter_pcap_packets(pcap_path):
        if len(pkt) < 16:
            continue
        (access_addr,) = struct.unpack("<I", pkt[10:14])
        if access_addr != conn_aa:
            continue

        llid = pkt[14] & 0x03
        pdu_len = pkt[15]
        if pdu_len == 0:
            continue
        payload = pkt[16 : 16 + pdu_len]

        if llid != 2 or len(payload) < 5:
            continue
        l2cap_len, cid = struct.unpack("<HH", payload[:4])
        if cid != 0x0004:
            continue

        att = payload[4 : 4 + l2cap_len]
        opcode = att[0]

        if opcode == 0x09 and len(att) >= 2:
            item_len = att[1]
            pos = 2
            while pos + item_len <= len(att):
                item = att[pos : pos + item_len]
                _, _, val_handle = struct.unpack("<HBH", item[:5])
                if item[5:] == char_uuid_le:
                    target_handle = val_handle
                pos += item_len
        elif opcode == 0x1B and len(att) >= 5:
            (handle,) = struct.unpack("<H", att[1:3])
            if target_handle is not None and handle != target_handle:
                continue
            (seq,) = struct.unpack("<H", att[3:5])
            chunks[seq] = att[5:].decode("utf-8", errors="replace")

    if target_handle is None:
        raise RuntimeError(f"Characteristic {char_uuid} not found in connection {hex(conn_aa)}")

    reassembled = "".join(chunks[seq] for seq in sorted(chunks))
    return target_handle, reassembled

def main() -> None:
    pcap_path = Path(__file__).parent / "capture-7 (3).pcap"
    mac, conn_aa = find_target_connection(pcap_path, TARGET_DEVICE_NAME)
    handle, log_text = extract_gatt_log(pcap_path, conn_aa, LOG_DATA_UUID)

    print(f"device trovato: {TARGET_DEVICE_NAME} ({mac})")
    print(f"access address conn: {hex(conn_aa)}")
    print(f"handle Log Data: {hex(handle)}")
    print("\n--- log ricostruito ---")
    print(log_text.strip())

    match = re.search(r"netsec\{[^}]+\}", log_text)
    if match:
        print(f"\nflag: {match.group(0)}")

if __name__ == "__main__":
    main()
