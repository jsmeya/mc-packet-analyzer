import time
from pathlib import Path
from scapy.all import sniff, AsyncSniffer, TCP, IP, wrpcap

SERVER_PORT = 25565
# Anchored to this file's folder, so captures land here no matter where the script is run from
CAPTURES_DIR = Path(__file__).resolve().parent / "captures"

def get_direction(packet):
    tcp = packet[TCP]
    if tcp.sport == SERVER_PORT:
        return "clientbound"
    if tcp.dport == SERVER_PORT:
        return "serverbound"
    return None

def process_packet(packet):
    if not (packet.haslayer(TCP) and packet.haslayer(IP)):
        return

    raw_bytes = bytes(packet[TCP].payload)
    if not raw_bytes:
        return
    # Outputting packet direction, byte size, and payload
    print(f"[{get_direction(packet)}] {len(raw_bytes)}B {raw_bytes}")
            

def run_async_sniffer():
    # store=True just stores the packet as a list in memory under sniffer.results
    sniffer = AsyncSniffer(filter="tcp port 25565", prn=process_packet, store=True)
    sniffer.start()
    start_time = time.perf_counter()

    try:
        while sniffer.thread.is_alive():
            time.sleep(0.5)
            
    except KeyboardInterrupt:
        pass

    finally:
        if sniffer.running:
            sniffer.stop()

        # results is None if the sniffer was stopped before capturing began
        packet_count = len(sniffer.results or [])
        output_packet_summary(start_time, packet_count)

        if packet_count == 0:
            print("\nNo packets captured, nothing to save.")
        else:
            CAPTURES_DIR.mkdir(exist_ok=True)
            capture_path = CAPTURES_DIR / f"capture_{time.strftime('%Y%m%d_%H%M%S')}.pcap"
            print(f"\nSaving packets to {capture_path}...")
            wrpcap(str(capture_path), sniffer.results)

        print("\nExiting...")

# Only when using AsyncSniffer()
def output_packet_summary(start_time, packet_count):
    print(f"\nTCP segments captured (both directions): {packet_count}")
    
    end_time = time.perf_counter()
    elapsed_time = end_time - start_time
    print(f"Time interval: {elapsed_time}")

    packet_rate = packet_count / elapsed_time
    print(f"TCP segments per second: {packet_rate}")

    return None

def main():

    print("Running packet sniffer on TCP port 25565...")
    print("'CTRL + C' to stop at any time.")

    run_async_sniffer()

if __name__ == "__main__":
    main()