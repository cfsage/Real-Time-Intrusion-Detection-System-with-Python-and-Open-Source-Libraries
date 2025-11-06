from packet_capture import PacketCapture
from traffic_analyzer import TrafficAnalyzer
from detection_engine import DetectionEngine
from alert_system import AlertSystem
import queue
from scapy.layers.inet import IP, TCP

class IntrusionDetectionSystem:
    def __init__(self, interface="eth0"):
        self.packet_capture = PacketCapture()
        self.traffic_analyzer = TrafficAnalyzer()
        self.detection_engine = DetectionEngine()
        self.alert_system = AlertSystem()

        self.interface = interface

    def start(self):
        print(f"Starting IDS on interface {self.interface}")
        self.packet_capture.start_capture(self.interface)

        while True:
            try:
                packet = self.packet_capture.packet_queue.get(timeout=1)
                features = self.traffic_analyzer.analyze_packet(packet)

                if features:
                    threats = self.detection_engine.detect_threats(features)

                    for threat in threats:
                        packet_info = {
                            'source_ip': packet[IP].src,
                            'destination_ip': packet[IP].dst,
                            'source_port': packet[TCP].sport,
                            'destination_port': packet[TCP].dport
                        }
                        self.alert_system.generate_alert(threat, packet_info)

            except queue.Empty:
                continue
            except KeyboardInterrupt:
                print("Stopping IDS...")
                self.packet_capture.stop()
                break

if __name__ == "__main__":
    # List available network interfaces
    from scapy.arch.windows import get_windows_if_list
    
    interfaces = get_windows_if_list()
    print("\nAvailable Network Interfaces:")
    print("-" * 80)
    for idx, iface in enumerate(interfaces):
        print(f"{idx}. Name: {iface['name']}")
        print(f"   Description: {iface['description']}")
        print(f"   MAC: {iface['mac']}")
        print("-" * 80)
    
    while True:
        try:
            choice = int(input("\nEnter the number of the interface you want to use: "))
            if 0 <= choice < len(interfaces):
                selected_interface = interfaces[choice]['name']
                break
            else:
                print("Invalid choice. Please try again.")
        except ValueError:
            print("Please enter a valid number.")
    
    ids = IntrusionDetectionSystem(interface=selected_interface)
    ids.start()