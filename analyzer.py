import time
from scapy.all import sniff, AsyncSniffer, TCP, IP

def process_packet(packet):
    if packet.haslayer(TCP) and packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        if src_ip == "192.168.1.214":
            raw_bytes = bytes(packet[TCP].payload)
            print(raw_bytes)

def run_async_sniffer():
    sniffer = AsyncSniffer(filter="tcp port 25565", prn=process_packet, store=True)
    sniffer.start()
    start_time = time.perf_counter()

    try:
        print("Running packet sniffer on TCP port 25565...")
        print("'CTRL + C' to stop at any time.")

        while sniffer.thread.is_alive():
            time.sleep(0.5)
            
    except KeyboardInterrupt:
        pass

    finally:
        if sniffer.running:
            packet_count = sniffer.stop()

        output_packet_summary(start_time, packet_count)

        print("\nExiting...")

# Only when using AsyncSniffer()
def output_packet_summary(start_time, packet_count):
    print(f"\nTotal packet count: {packet_count}")
    
    end_time = time.perf_counter()
    elapsed_time = end_time - start_time
    print(f"Time interval: {elapsed_time}")

    packet_rate = packet_count / elapsed_time
    print(f"Packets per second: {packet_rate}")

    return None

def main():
    dir_option = input("Would you like to specify outbound traffic? (y/n): ").lower()

    if dir_option == "y":
        direction = "outbound"
    elif dir_option == "n":
        direction = "inbound"

    run_async_sniffer(direction)

if __name__ == "__main__":
    main()