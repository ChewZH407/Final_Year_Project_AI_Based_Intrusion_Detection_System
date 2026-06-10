# ids_engine.py
import time
import queue
import threading
from collections import deque
import numpy as np
import psutil  # <--- NEW: Hardware tracking library
from scapy.all import sniff, IP, TCP, UDP

# Import custom modules
from logger import SystemLogger
from metrics_tracker import PerformanceTracker
from database_manager import initialize_database, db_log_threat, db_log_system_performance
from ai_model import build_cnn_lstm_model
from config import SEQ_LENGTH, FEATURE_DIM, CLASSIFICATION_THRESHOLD

class IDSEngine:
    def __init__(self, gui_log_callback=None, alert_callback=None, stats_callback=None):
        self.is_running = False
        
        # Thread-safe in-memory queue for packet processing decoupling
        self.packet_queue = queue.Queue(maxsize=1000) 
        self.packet_window = deque(maxlen=SEQ_LENGTH)
        
        # Performance Tracking Variables
        self.latest_latency = 0.0
        self.dropped_packets = 0
        
        # Callbacks and Modules
        self.logger = SystemLogger(ui_callback=gui_log_callback)
        self.metrics = PerformanceTracker()
        self.alert_callback = alert_callback
        self.stats_callback = stats_callback
        
        self.dynamic_threshold = CLASSIFICATION_THRESHOLD
        
        # Initialize sub-systems
        initialize_database(self.logger)
        
        self.logger.info("SYSTEM", "Loading CNN-LSTM weights into memory...")
        self.model = build_cnn_lstm_model()
        
        # Start the background threads
        self.processor_thread = threading.Thread(target=self._process_queue_loop, daemon=True)
        self.processor_thread.start()
        
        # --- NEW: Hardware tracking thread ---
        self.hardware_thread = threading.Thread(target=self._hardware_logging_loop, daemon=True)
        self.hardware_thread.start()

    def start_sniffing(self, interface=None):
        if self.is_running:
            self.logger.warning("SYSTEM", "Sniffer is already running. Ignoring request.")
            return

        self.is_running = True
        self.logger.info("NETWORK", f"Starting promiscuous capture on interface: {interface or 'Default'}")
        
        def sniffer_worker():
            try:
                while self.is_running:
                    sniff(iface=interface, prn=self.packet_callback, store=False, timeout=5)
            except Exception as e:
                self.logger.error("NETWORK", f"Sniffer crashed: {str(e)}")
                self.is_running = False
                
        self.sniff_thread = threading.Thread(target=sniffer_worker, daemon=True)
        self.sniff_thread.start()

    def packet_callback(self, packet):
        if not self.is_running:
            return
            
        try:
            self.packet_queue.put_nowait(packet)
        except queue.Full:
            # If the queue overflows, log the dropped packet for the database
            self.dropped_packets += 1
            pass 

    def extract_packet_features(self, packet):
        features = {
            "timestamp": float(packet.time),
            "src_ip": None, "dst_ip": None,
            "protocol": 0, "length": len(packet), "tcp_flags": 0
        }
        
        if IP in packet:
            features["src_ip"] = packet[IP].src
            features["dst_ip"] = packet[IP].dst
            features["protocol"] = packet[IP].proto
            
        if TCP in packet:
            features["tcp_flags"] = int(packet[TCP].flags)
            
        return features

    def scale_features(self, feature_dict):
        vec = [
            feature_dict["protocol"] / 255.0,
            feature_dict["length"] / 65535.0,
            feature_dict["tcp_flags"] / 255.0,
            0, 0, 0, 0, 0 
        ]
        return vec

    def update_sliding_window(self, new_vector):
        self.packet_window.append(new_vector)
        if len(self.packet_window) == SEQ_LENGTH:
            return np.array([self.packet_window]) 
        return None

    def evaluate_sequence(self, sequence_window):
        start_time = time.perf_counter()
        prediction = self.model.predict(sequence_window, verbose=0)[0][0]
        latency_ms = (time.perf_counter() - start_time) * 1000
        
        # Save latency for the database tracker
        self.latest_latency = latency_ms
        
        return float(prediction), latency_ms

    def classify_threat_vector(self, anomaly_score, raw_features):
        if anomaly_score <= self.dynamic_threshold:
            return "Normal Traffic"
            
        flags = raw_features.get("tcp_flags", 0)
        protocol = raw_features.get("protocol", 0)
        
        if protocol == 6 and flags == 2:
            return "DoS Flood (SYN)"
        elif protocol == 17:
            return "UDP Amplification Attack"
        elif protocol == 6 and flags == 24:
            return "Brute Force / Data Exfiltration"
        else:
            return "Generic Anomalous Sequence"

    def _process_queue_loop(self):
        while True:
            try:
                packet = self.packet_queue.get(timeout=2.0)
                
                raw_features = self.extract_packet_features(packet)
                if not raw_features["src_ip"]: 
                    continue 
                
                scaled_vector = self.scale_features(raw_features)
                sequence_matrix = self.update_sliding_window(scaled_vector)
                
                if sequence_matrix is not None:
                    anomaly_score, latency_ms = self.evaluate_sequence(sequence_matrix)
                    
                    if self.stats_callback:
                        self.stats_callback(anomaly_score, latency_ms)
                    
                    if anomaly_score > self.dynamic_threshold:
                        threat_label = self.classify_threat_vector(anomaly_score, raw_features)
                        self.logger.warning("INFERENCE", f"Anomaly detected. Score: {anomaly_score:.2f}. Class: {threat_label}.")
                        
                        db_log_threat(
                            self.logger, raw_features["src_ip"], raw_features["dst_ip"], 
                            str(raw_features["protocol"]), raw_features["length"], anomaly_score, threat_label
                        )
                        
                        if self.alert_callback:
                            self.alert_callback(raw_features["src_ip"], threat_label, anomaly_score)
                            
                    self.packet_window.clear()
                        
            except queue.Empty:
                pass 
            except Exception as e:
                self.logger.error("ENGINE", f"Queue processing error: {e}")

    def _hardware_logging_loop(self):
        """NEW: Checks PC health every 30 seconds and logs it to the database."""
        while True:
            time.sleep(30) # Wait 30 seconds between logs
            if self.is_running:
                try:
                    # Get real PC stats
                    cpu = psutil.cpu_percent(interval=1)
                    # Convert RAM bytes to Megabytes
                    mem = psutil.virtual_memory().used / (1024 * 1024) 
                    
                    # Write to the system_performance table
                    db_log_system_performance(cpu, mem, self.latest_latency, self.dropped_packets)
                    
                    # Reset dropped packets counter after logging
                    self.dropped_packets = 0 
                except Exception:
                    pass # Ignore errors here so we don't crash the main app

    def run_offline_accuracy_report(self):
        """Grades the AI against training_data.csv to populate the UI report."""
        import os
        import pandas as pd
        
        if not os.path.exists("training_data.csv"):
            return None # File missing
            
        self.metrics = PerformanceTracker() # Reset the counters to zero
        
        # Read the full, corrected dataset you created
        df = pd.read_csv("training_data.csv")
        
        if len(df) <= SEQ_LENGTH:
            # Not enough packets to form a 20-packet window
            return self.metrics.generate_accuracy_report() 
            
        # 1. Translate Human-Readable DB columns into AI Math Features
        features = []
        labels = df['is_attack'].values
        
        for index, row in df.iterrows():
            protocol_scaled = float(row['protocol']) / 255.0 if str(row['protocol']).isdigit() else 0.02
            length_scaled = float(row['packet_length']) / 65535.0
            tcp_flags_scaled = 0.0 
            
            vector = [protocol_scaled, length_scaled, tcp_flags_scaled, 0.0, 0.0, 0.0, 0.0, 0.0]
            features.append(vector)
            
        # 2. Convert flat rows to temporal sliding windows
        xs, ys = [], []
        for i in range(len(features) - SEQ_LENGTH):
            xs.append(features[i:(i + SEQ_LENGTH)])
            # If any packet in the sequence was tagged a threat, the whole sequence is a threat
            ys.append(1 if sum(labels[i:(i + SEQ_LENGTH)]) > 0 else 0)
            
        if not xs: 
            return self.metrics.generate_accuracy_report()
            
        # 3. Run AI predictions on the data
        predictions = self.model.predict(np.array(xs), verbose=0)
        
        # 4. Grade the AI's guesses vs your Answer Key!
        for i in range(len(predictions)):
            is_actual_threat = (ys[i] == 1)
            is_predicted_threat = (predictions[i][0] > self.dynamic_threshold)
            self.metrics.update_metrics(is_actual_threat, is_predicted_threat)
            
        return self.metrics.generate_accuracy_report()

    def stop_sniffing(self):
        self.is_running = False
        self.logger.info("SYSTEM", "Packet sniffing halted.")