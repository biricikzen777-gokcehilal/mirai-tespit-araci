import argparse
import json
import re
import struct
import socket
from datetime import datetime, timezone
from collections import defaultdict

class MiraiDetector:
    def __init__(self):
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
        self.default_users = {"admin", "root", "support", "user", "guest", "ubnt"}
        self.download_patterns = re.compile(r"(wget|curl|tftp|chmod\s+\+x|/tmp/|/var/run/)", re.IGNORECASE)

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
        print(json.dumps(alert, indent=2, ensure_ascii=False))

    def process_tcp_segment(self, src_ip, dst_ip, sport, dport, payload_bytes):
        if not payload_bytes:
            return
        payload = payload_bytes.decode(errors="ignore")

        # Saldirgandan Hedef IoT (Port 23) yonune giden trafik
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

                # RULE-03: Zararli yuk indirme / calistirma davranisi
                if state["compromised"] and self.download_patterns.search(line):
                    if line not in state["payload_commands"]:
                        state["payload_commands"].append(line)
                        self.emit_alert(
                            "MIRAI-RULE-03", "HIGH",
                            "RULE-03: Ingress Tool Transfer / Payload Execution",
                            ["T1105"], attacker, target,
                            {"command": line}
                        )
                        # RULE-04: Tam Zincir Korelasyonu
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

        # Hedef IoT (Port 23) cihazindan Saldirgana donen yanitlar
        elif sport == 23:
            attacker, target = dst_ip, src_ip
            state = self.sessions[(attacker, target)]

            # RULE-01: Basarisiz giris tespiti
            if "Login incorrect" in payload:
                state["failed_logins"] += 1
                if state["failed_logins"] == 2:
                    self.emit_alert(
                        "MIRAI-RULE-01", "MEDIUM",
                        "RULE-01: Telnet Brute-Force Detected",
                        ["T1110"], attacker, target,
                        {"failed_attempts": state["failed_logins"]}
                    )

            # RULE-02: Basarili oturum acilisi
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

    def analyze_pcap(self, pcap_path):
        print(f"[*] '{pcap_path}' analiz ediliyor...\n")
        with open(pcap_path, "rb") as f:
            global_header = f.read(24)
            if len(global_header) < 24:
                print("[!] Gecersiz PCAP dosyasi.")
                return
            magic = struct.unpack("<I", global_header[:4])[0]
            endian = "<" if magic in (0xa1b2c3d4, 0xa1b23c4d) else ">"

            while True:
                pkt_header = f.read(16)
                if len(pkt_header) < 16:
                    break
                _, _, incl_len, _ = struct.unpack(endian + "IIII", pkt_header)
                pkt_data = f.read(incl_len)
                if len(pkt_data) < 54:
                    continue

                # Ethernet (14 byte) -> IPv4 kontrolu (0x0800)
                eth_type = struct.unpack("!H", pkt_data[12:14])[0]
                if eth_type != 0x0800:
                    continue

                ip_header = pkt_data[14:34]
                ihl = (ip_header[0] & 0x0F) * 4
                proto = ip_header[9]
                if proto != 6:  # Sadece TCP
                    continue

                src_ip = socket.inet_ntoa(ip_header[12:16])
                dst_ip = socket.inet_ntoa(ip_header[16:20])

                tcp_start = 14 + ihl
                if len(pkt_data) < tcp_start + 20:
                    continue
                tcp_header = pkt_data[tcp_start:tcp_start+20]
                sport, dport = struct.unpack("!HH", tcp_header[:4])
                tcp_offset = ((tcp_header[12] >> 4) & 0x0F) * 4

                payload_start = tcp_start + tcp_offset
                payload_bytes = pkt_data[payload_start:]
                self.process_tcp_segment(src_ip, dst_ip, sport, dport, payload_bytes)

        print(f"\n[*] Analiz tamamlandi. Toplam uretilen alarm sayisi: {len(self.alerts)}")
        with open("alerts_output.json", "w", encoding="utf-8") as out:
            json.dump(self.alerts, out, indent=2, ensure_ascii=False)
        print("[*] Alarmlar 'alerts_output.json' dosyasina kaydedildi.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Mirai Botnet Tespit Araci (Zero-Dependency)")
    parser.add_argument("--pcap", required=True, help="Analiz edilecek .pcap dosya yolu")
    args = parser.parse_args()

    detector = MiraiDetector()
    detector.analyze_pcap(args.pcap)
