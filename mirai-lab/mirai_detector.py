import argparse
import json
import re
import struct
import socket
from datetime import datetime, timezone
from collections import defaultdict

class MiraiDetector:
    def __init__(self, output_file="alerts_output.json"):
        self.output_file = output_file
        self.sessions = defaultdict(lambda: {
            "failed_logins": 0,
            "compromised": False,
            "compromised_user": None,
            "payload_commands": [],
            "stream_buffer": "",
            "last_user_attempt": None,
            "alerts_sent": set()
        })
        self.alerts = []
        self.default_users = {"admin", "root", "support", "user", "guest", "ubnt", "pi", "supervisor"}
        # Atlatma (Evasion) direnci: wget, curl, tftp, nc, base64, gizli dizinler ve chmod +x
        self.download_patterns = re.compile(
            r"(wget|curl|tftp|nc\s+|netcat|base64|chmod\s+(\+x|777)|/tmp/|/var/run/|/dev/shm/)",
            re.IGNORECASE
        )

    def normalize_command(self, cmd):
        # w\get veya 'w''get' gibi basit karakter gizlemelerini temizle
        cleaned = cmd.replace("\\", "").replace("'", "").replace('"', "")
        return cleaned

    def emit_alert(self, alert_id, severity, rule_name, mitre_list, src_ip, dst_ip, evidence):
        key = (alert_id, src_ip, dst_ip)
        if key in self.sessions[(src_ip, dst_ip)]["alerts_sent"]:
            return
        self.sessions[(src_ip, dst_ip)]["alerts_sent"].add(key)

        alert = {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "alert_id": alert_id,
            "severity": severity,
            "rule_triggered": rule_name,
            "mitre_attack": mitre_list,
            "source_ip": src_ip,
            "target_ip": dst_ip,
            "evidence": evidence
        }
        self.alerts.append(alert)
        print(json.dumps(alert, indent=2, ensure_ascii=False), flush=True)
        with open(self.output_file, "w", encoding="utf-8") as out:
            json.dump(self.alerts, out, indent=2, ensure_ascii=False)

    def process_tcp_segment(self, src_ip, dst_ip, sport, dport, payload_bytes):
        if not payload_bytes:
            return
        payload = payload_bytes.decode(errors="ignore")

        if dport == 23:
            attacker, target = src_ip, dst_ip
            state = self.sessions[(attacker, target)]
            state["stream_buffer"] += payload

            while "\n" in state["stream_buffer"] or "\r" in state["stream_buffer"]:
                parts = re.split(r"[\r\n]+", state["stream_buffer"], maxsplit=1)
                line = parts[0].strip()
                state["stream_buffer"] = parts[1] if len(parts) > 1 else ""
                if not line:
                    continue

                if not state["compromised"] and line in self.default_users:
                    state["last_user_attempt"] = line

                normalized_line = self.normalize_command(line)
                if state["compromised"] and self.download_patterns.search(normalized_line):
                    if line not in state["payload_commands"]:
                        state["payload_commands"].append(line)
                        self.emit_alert(
                            "MIRAI-RULE-03", "HIGH",
                            "RULE-03: Ingress Tool Transfer / Payload Execution",
                            ["T1105"], attacker, target,
                            {"command": line}
                        )
                        if state["failed_logins"] >= 2:
                            self.emit_alert(
                                "MIRAI-CHAIN-001", "CRITICAL",
                                "RULE-04: Mirai Infection Kill Chain",
                                ["T1110", "T1078.001", "T1105"], attacker, target,
                                {
                                    "failed_logins": state["failed_logins"],
                                    "compromised_user": state["compromised_user"] or "admin",
                                    "payload_commands": state["payload_commands"]
                                }
                            )

        elif sport == 23:
            attacker, target = dst_ip, src_ip
            state = self.sessions[(attacker, target)]

            if "Login incorrect" in payload:
                state["failed_logins"] += 1
                if state["failed_logins"] == 2:
                    self.emit_alert(
                        "MIRAI-RULE-01", "MEDIUM",
                        "RULE-01: Telnet Brute-Force Detected",
                        ["T1110"], attacker, target,
                        {"failed_attempts": state["failed_logins"]}
                    )

            if ("Welcome to Alpine" in payload or re.search(r"[~\/]\s*[#\$]", payload)) and not state["compromised"] and (state["failed_logins"] >= 1 or state["last_user_attempt"] in self.default_users):
                state["compromised"] = True
                state["compromised_user"] = state["last_user_attempt"] or "admin"
                self.emit_alert(
                    "MIRAI-RULE-02", "HIGH",
                    "RULE-02: Successful Login After Brute-Force / Default Account",
                    ["T1078.001"], attacker, target,
                    {
                        "compromised_user": state["compromised_user"],
                        "prior_failed_logins": state["failed_logins"]
                    }
                )

    def parse_ethernet_frame(self, pkt_data):
        if len(pkt_data) < 54:
            return
        eth_type = struct.unpack("!H", pkt_data[12:14])[0]
        if eth_type != 0x0800:
            return
        ip_header = pkt_data[14:34]
        ihl = (ip_header[0] & 0x0F) * 4
        if ip_header[9] != 6:
            return
        src_ip = socket.inet_ntoa(ip_header[12:16])
        dst_ip = socket.inet_ntoa(ip_header[16:20])
        tcp_start = 14 + ihl
        if len(pkt_data) < tcp_start + 20:
            return
        tcp_header = pkt_data[tcp_start:tcp_start+20]
        sport, dport = struct.unpack("!HH", tcp_header[:4])
        tcp_offset = ((tcp_header[12] >> 4) & 0x0F) * 4
        payload_bytes = pkt_data[tcp_start + tcp_offset:]
        self.process_tcp_segment(src_ip, dst_ip, sport, dport, payload_bytes)

    def analyze_pcap(self, pcap_path):
        print(f"[*] '{pcap_path}' analiz ediliyor...\n")
        with open(pcap_path, "rb") as f:
            global_header = f.read(24)
            if len(global_header) < 24:
                return
            magic = struct.unpack("<I", global_header[:4])[0]
            endian = "<" if magic in (0xa1b2c3d4, 0xa1b23c4d) else ">"
            while True:
                pkt_header = f.read(16)
                if len(pkt_header) < 16:
                    break
                _, _, incl_len, _ = struct.unpack(endian + "IIII", pkt_header)
                self.parse_ethernet_frame(f.read(incl_len))
        print(f"\n[*] Analiz tamamlandi. Toplam uretilen alarm sayisi: {len(self.alerts)}")

    def sniff_live(self, iface):
        print(f"[*] Canli ag dinleniyor ({iface})... Makineyi ve araci kapatmayin!", flush=True)
        raw_sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        raw_sock.bind((iface, 0))
        while True:
            pkt_data, _ = raw_sock.recvfrom(65535)
            self.parse_ethernet_frame(pkt_data)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Mirai Botnet Tespit Araci")
    parser.add_argument("--pcap", type=str, help="Analiz edilecek .pcap dosya yolu")
    parser.add_argument("--live", type=str, help="Canli dinlenecek Linux ag arayuzu (orn: eth0)")
    args = parser.parse_args()

    if args.pcap:
        detector = MiraiDetector(output_file="alerts_output.json")
        detector.analyze_pcap(args.pcap)
    elif args.live:
        detector = MiraiDetector(output_file="live_alerts.json")
        detector.sniff_live(args.live)
    else:
        print("Kullanim: python mirai_detector.py --pcap mirai_capture.pcap  VEYA  --live eth0")
