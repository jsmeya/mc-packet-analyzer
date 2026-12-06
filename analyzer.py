import itertools
import time
from pathlib import Path
from scapy.all import AsyncSniffer, TCP, IP, wrpcap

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

def print_segment(index, packet):
    if not (packet.haslayer(TCP) and packet.haslayer(IP)):
        return

    raw_bytes = bytes(packet[TCP].payload)
    if not raw_bytes:
        return
    
    # Outputting packet index, direction, byte size, and payload
    print(f"#{index} [{get_direction(packet)}] {len(raw_bytes)}B {raw_bytes}")
            

def run_async_sniffer():
    segment_numbers = itertools.count()

    # store=True just stores the packet as a list in memory under sniffer.results
    sniffer = AsyncSniffer(
        filter="tcp port 25565",
        prn=lambda packet: print_segment(next(segment_numbers), packet),
        store=True,
    )
    sniffer.start()
    start_time = time.perf_counter()

    try:
        while sniffer.thread.is_alive():
            time.sleep(0.5)
            
    except KeyboardInterrupt:
        pass

    if sniffer.running:
        sniffer.stop()

    # results is None if the sniffer was stopped before capturing began
    packets = list(sniffer.results or [])
    output_packet_summary(start_time, len(packets))

    return packets

def save_capture(packets):
    CAPTURES_DIR.mkdir(exist_ok=True)
    capture_path = CAPTURES_DIR / f"capture_{time.strftime('%Y%m%d_%H%M%S')}.pcap"
    print(f"\nSaving packets to {capture_path}...")
    wrpcap(str(capture_path), packets)

    return capture_path

# Only when using AsyncSniffer()
def output_packet_summary(start_time, packet_count):
    print(f"\nTCP segments captured (both directions): {packet_count}")
    
    end_time = time.perf_counter()
    elapsed_time = end_time - start_time
    print(f"Time interval: {elapsed_time}")

    packet_rate = packet_count / elapsed_time
    print(f"TCP segments per second: {packet_rate}")

    return None

def ask(question):
    # Default is no: Enter, Ctrl+C, or anything other than y/yes all count as no
    try:
        answer = input(f"{question} (y/n): ")
    except (KeyboardInterrupt, EOFError):
        print()
        return False

    return answer.strip().lower() in ("y", "yes")

def decode(packets):
    # Placeholder until the decoder exists
    print("Decoding is not implemented yet.")

def main():

    print("Running packet sniffer on TCP port 25565...")
    print("'CTRL + C' to stop at any time.")

    packets = run_async_sniffer()

    if not packets:
        print("\nNo packets captured, nothing to save.")
    else:
        save_capture(packets)
        if ask("\nDecode packets?"):
            decode(packets)

    print("\nExiting...")

if __name__ == "__main__":
    main()