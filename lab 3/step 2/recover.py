"""recupera il login http del lab 3 step 2 dal pcap"""
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PCAP = ROOT / "capture-7 (2).pcap"
KNOWN = ROOT / "expense-form.txt"
TSHARK = Path(r"C:\Program Files\Wireshark\tshark.exe")
BEFORE_FRAME = 190
AFTER_FRAME = 385
PAYLOAD_OFFSET = 48
CCMP_MIC_LEN = 8

def field(frame: int, name: str) -> str:
    return subprocess.check_output(
        [str(TSHARK), "-r", str(PCAP), "-Y", f"frame.number=={frame}",
         "-T", "fields", "-e", name], text=True
    ).strip()

def encrypted_body(frame: int) -> bytes:
    value = field(frame, "data.data")
    if not value:
        raise ValueError(f"frame {frame} senza corpo cifrato")
    return bytes.fromhex(value)

before = encrypted_body(BEFORE_FRAME)
after = encrypted_body(AFTER_FRAME)
known = KNOWN.read_bytes()
if len(before) - PAYLOAD_OFFSET - CCMP_MIC_LEN != len(known):
    raise ValueError("la lunghezza del payload del frame 190 non torna con la expense form")
if field(BEFORE_FRAME, "wlan.ta") != "f0:18:98:b3:ea:c5" or field(AFTER_FRAME, "wlan.ta") != "f0:18:98:b3:ea:c5":
    raise ValueError("i due frame non vengono dallo stesso trasmettitore")
if field(BEFORE_FRAME, "wlan.ccmp.extiv") != field(AFTER_FRAME, "wlan.ccmp.extiv"):
    raise ValueError("i due frame non riusano lo stesso PN")

length = min(len(after) - PAYLOAD_OFFSET - CCMP_MIC_LEN, len(known))
recovered = bytes(
    before[PAYLOAD_OFFSET + i] ^ known[i] ^ after[PAYLOAD_OFFSET + i]
    for i in range(length)
)
text = recovered.decode("utf-8", "replace")
if not text.startswith("POST /login HTTP/1.1\r\n"):
    raise ValueError("i byte recuperati non iniziano con la richiesta di login")
match = re.search(r"password=(netsec\{[^}]+\})", text)
headers, form_body = text.split("\r\n\r\n", 1)
content_length = int(re.search(r"(?im)^Content-Length: (\d+)$", headers).group(1))
if len(form_body.encode("utf-8")) != content_length:
    raise ValueError("il body recuperato non torna col Content-Length")
if not match:
    raise ValueError("nessuna flag netsec nel login recuperato")

(ROOT / "recovered-login.txt").write_bytes(recovered)
(ROOT / "flag.txt").write_text(match.group(1) + "\n", encoding="ascii")
print(f"frame {BEFORE_FRAME}: PN {field(BEFORE_FRAME, 'wlan.ccmp.extiv')}, {len(before)} byte cifrati")
print(f"frame {AFTER_FRAME}: PN {field(AFTER_FRAME, 'wlan.ccmp.extiv')}, {len(after)} byte cifrati")
print(f"plaintext noto: {len(known)} byte, login recuperato: {len(recovered)} byte")
print(text)
print("flag:", match.group(1))
