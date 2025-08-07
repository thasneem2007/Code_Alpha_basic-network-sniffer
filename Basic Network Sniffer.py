from scapy.all import sniff, IP, TCP, UDP, Raw
from datetime import datetime

def process_packet(packet):
    if IP in packet:
        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        proto = ip_layer.proto
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        print(f"[{timestamp}] {src_ip} -> {dst_ip} | Protocol: {proto}")

        if TCP in packet:
            tcp_layer = packet[TCP]
            print(f"  [TCP] Src Port: {tcp_layer.sport}, Dst Port: {tcp_layer.dport}")
            if Raw in packet:
                print(f"  [TCP Payload]: {packet[Raw].load[:64]}")  # Preview payload

        elif UDP in packet:
            udp_layer = packet[UDP]
            print(f"  [UDP] Src Port: {udp_layer.sport}, Dst Port: {udp_layer.dport}")

print("🔍 Sniffing started... Press Ctrl+C to stop.")
sniff(filter="ip", prn=process_packet, store=0)

