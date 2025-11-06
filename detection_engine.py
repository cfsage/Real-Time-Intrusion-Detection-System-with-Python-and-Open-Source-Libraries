from sklearn.ensemble import IsolationForest
import numpy as np

class DetectionEngine:
    def __init__(self):
        self.anomaly_detector = IsolationForest(
            contamination=0.1,
            random_state=42
        )
        self.signature_rules = self.load_signature_rules()
        self.initialize_with_test_data()

    def load_signature_rules(self):
        return {
            'syn_flood': {
                'condition': lambda features: (
                    features['tcp_flags'] == 2 and  # SYN flag
                    features['packet_rate'] > 100
                )
            },
            'port_scan': {
                'condition': lambda features: (
                    features['packet_size'] < 100 and
                    features['packet_rate'] > 50
                )
            }
        }

    def train_anomaly_detector(self, normal_traffic_data):
        self.anomaly_detector.fit(normal_traffic_data)

    def initialize_with_test_data(self):
        # Import required modules
        from scapy.all import IP, TCP
        from traffic_analyzer import TrafficAnalyzer
        
        # Create analyzer for processing test data
        analyzer = TrafficAnalyzer()
        
        # Generate normal traffic data for training
        normal_packets = [
            IP(src="192.168.1.1", dst="192.168.1.2") / TCP(sport=1234, dport=80, flags="A"),
            IP(src="192.168.1.3", dst="192.168.1.4") / TCP(sport=1235, dport=443, flags="P"),
            # Add more variations of normal traffic
            IP(src="192.168.1.5", dst="192.168.1.6") / TCP(sport=1236, dport=8080, flags="A"),
            IP(src="192.168.1.7", dst="192.168.1.8") / TCP(sport=1237, dport=8443, flags="P"),
        ]

        # Process normal packets and extract features for training
        training_data = []
        for packet in normal_packets:
            features = analyzer.analyze_packet(packet)
            if features:
                feature_vector = [
                    features['packet_size'],
                    features['packet_rate'],
                    features['byte_rate']
                ]
                training_data.append(feature_vector)

        # Train the anomaly detector with normal traffic data
        if training_data:
            print("Training anomaly detector with normal traffic patterns...")
            self.anomaly_detector.fit(np.array(training_data))
            print("Anomaly detector training completed.")

    def detect_threats(self, features):
        # Convert features to a feature vector for anomaly detection
        feature_vector = np.array([[
            features['packet_size'],
            features['packet_rate'],
            features['byte_rate']
        ]])

        threats = []

        # Signature-based detection
        for rule_name, rule in self.signature_rules.items():
            if rule['condition'](features):
                threats.append({
                    'type': 'signature',
                    'rule': rule_name,
                    'confidence': 1.0
                })

        # Anomaly-based detection
        feature_vector = np.array([[
            features['packet_size'],
            features['packet_rate'],
            features['byte_rate']
        ]])

        anomaly_score = self.anomaly_detector.score_samples(feature_vector)[0]
        if anomaly_score < -0.5:  # Threshold for anomaly detection
            threats.append({
                'type': 'anomaly',
                'score': anomaly_score,
                'confidence': min(1.0, abs(anomaly_score))
            })

        return threats