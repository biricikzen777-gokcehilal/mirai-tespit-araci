import struct, socket, time

def write_pcap(filename, packets):
    with open(filename, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        ts = int(time.time())
        for i, (src, dst, sport, dport, payload) in enumerate(packets):
            eth = b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x11\x22\x33\x44\x55\x66" + b"\x08\x00"
            tcp = struct.pack("!HHIIBBHHH", sport, dport, i*100+1, 1, (5 << 4), 0x18, 8192, 0, 0)
            ip_len = 20 + len(tcp) + len(payload)
            ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_len, i+1, 0, 64, 6, 0, socket.inet_aton(src), socket.inet_aton(dst))
            frame = eth + ip + tcp + payload
            f.write(struct.pack("<IIII", ts + i, 0, len(frame), len(frame)))
            f.write(frame)

# Zararsiz yonetici trafigi: Ilk denemede basarili giris ve rutin bakim komutlari
benign_pkts = [
    ("172.28.0.10", "172.28.0.50", 23, 51234, b"login: "),
    ("172.28.0.50", "172.28.0.10", 51234, 23, b"sysadmin\r\n"),
    ("172.28.0.10", "172.28.0.50", 23, 51234, b"Password: "),
    ("172.28.0.50", "172.28.0.10", 51234, 23, b"Str0ngP@ss!\r\n"),
    ("172.28.0.10", "172.28.0.50", 23, 51234, b"Welcome to Alpine!\r\n~ $ "),
    ("172.28.0.50", "172.28.0.10", 51234, 23, b"uptime\r\n"),
    ("172.28.0.50", "172.28.0.10", 51234, 23, b"df -h\r\n"),
    ("172.28.0.50", "172.28.0.10", 51234, 23, b"exit\r\n")
]
write_pcap("benign_traffic.pcap", benign_pkts)
print("[*] Temiz trafik dosyasi 'benign_traffic.pcap' olusturuldu.")
