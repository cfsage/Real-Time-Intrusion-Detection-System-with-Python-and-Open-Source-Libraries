# Real-Time Intrusion Detection System with Python and Open Source Libraries

## Overview
This project is a real-time Intrusion Detection System (IDS) built in Python using open-source libraries such as Scapy and scikit-learn. It captures network packets, analyzes traffic, detects threats using both signature-based and anomaly-based methods, and generates alerts for suspicious activity.

## Features
- **Packet Capture:** Uses Scapy to capture live network traffic from a selected interface.
- **Traffic Analysis:** Extracts features from packets and maintains flow statistics.
- **Detection Engine:**
  - Signature-based detection for common attacks (e.g., SYN flood, port scan).
  - Anomaly-based detection using an IsolationForest model trained on normal traffic data.
- **Alert System:** Generates alerts for detected threats with relevant packet information.
- **Test Suite:** Includes `Test.py` for simulating normal and attack traffic to validate IDS functionality.

## Usage
1. **Install Dependencies**
   ```bash
   pip install -r requirements.txt
   ```
2. **Run the IDS**
   ```bash
   python main.py
   ```
   - The program will list available network interfaces. Select the interface to monitor.
   - The IDS will start capturing and analyzing traffic in real time.

3. **Run Tests**
   ```bash
   python Test.py
   ```
   - Simulates various traffic scenarios and prints detection results.

## File Structure
- `main.py` - Entry point; manages IDS lifecycle and user interface.
- `packet_capture.py` - Handles packet capture using Scapy.
- `traffic_analyzer.py` - Extracts features and maintains flow statistics.
- `detection_engine.py` - Implements signature and anomaly-based detection.
- `alert_system.py` - Generates alerts for detected threats.
- `Test.py` - Test suite for simulating traffic and validating detection.
- `requirements.txt` - Python dependencies.

## How Detection Works
- **Signature-Based:** Checks packet features against predefined rules for known attacks.
- **Anomaly-Based:** Trains an IsolationForest model on normal traffic (from test data or initial capture). Flags traffic that deviates significantly from normal patterns.

## Notes
- Administrator/root privileges may be required for packet capture.
- Interface names differ between Windows and Linux. The program lists available interfaces for selection.
- The anomaly detector is trained on normal traffic patterns from `Test.py` during initialization.

## Requirements
- Python 3.8+
- Scapy
- scikit-learn
- numpy

## License
See `LICENSE` for details.

## Contributing
Pull requests and suggestions are welcome!

## Author
cfsage