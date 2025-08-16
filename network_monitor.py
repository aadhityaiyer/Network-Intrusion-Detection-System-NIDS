import pandas as pd
import numpy as np
from datetime import datetime
import time
from model_trainer import ModelTrainer
import joblib
from scapy.all import sniff, IP, TCP, UDP, ICMP
from threading import Thread, Event
import queue

class NetworkMonitor:
    def __init__(self):
        # Load pre-trained model and scaler
        self.model, self.scaler = ModelTrainer.load_model()
        self.packet_history = []
        self.anomaly_count = 0
        self.total_packets = 0
        
        # Packet capture settings
        self.packet_queue = queue.Queue(maxsize=1000)
        self.capture_thread = None
        self.stop_capture = Event()
        self.is_capturing = False
        
        # Store categorical columns for feature preparation
        self.categorical_columns = ['protocol_type', 'service', 'flag']
        
        # Define all possible values for categorical features based on NSL-KDD dataset
        self.protocol_types = ['tcp', 'udp', 'icmp']
        self.services = ['http', 'ftp_data', 'smtp', 'ssh', 'telnet', 'ftp', 'eco_i', 'other']
        self.flags = ['SF', 'S0', 'REJ', 'RSTR', 'RSTO', 'SH', 'S1', 'S2', 'RSTOS0', 'S3', 'OTH']
        
        # Create a sample packet with all possible categorical values to get complete one-hot encoding
        sample_data = []
        for protocol in self.protocol_types:
            for service in self.services:
                for flag in self.flags:
                    sample_data.append({
                        'protocol_type': protocol,
                        'service': service,
                        'flag': flag
                    })
        
        # Get training categorical columns
        sample_df = pd.DataFrame(sample_data)
        train_categorical = pd.get_dummies(sample_df[self.categorical_columns])
        self.train_categorical_columns = train_categorical.columns
        
    def start_capture(self):
        """Start capturing network packets"""
        if not self.is_capturing:
            self.stop_capture.clear()
            self.capture_thread = Thread(target=self._capture_packets)
            self.capture_thread.daemon = True
            self.capture_thread.start()
            self.is_capturing = True
    
    def stop_capture(self):
        """Stop capturing network packets"""
        if self.is_capturing:
            self.stop_capture.set()
            self.capture_thread.join()
            self.is_capturing = False
    
    def _capture_packets(self):
        """Capture network packets using scapy"""
        try:
            sniff(prn=self._process_packet, stop_filter=lambda _: self.stop_capture.is_set())
        except Exception as e:
            print(f"Error capturing packets: {e}")
    
    def _process_packet(self, pkt):
        """Process a captured packet and convert it to features"""
        if IP not in pkt:
            return
        
        # Extract basic packet information
        packet = {
            'duration': 0,  # Will be calculated based on flow
            'protocol_type': self._get_protocol_type(pkt),
            'service': self._get_service(pkt),
            'flag': self._get_tcp_flags(pkt),
            'src_bytes': len(pkt),
            'dst_bytes': 0,  # Will be updated based on flow
            'land': 1 if pkt[IP].src == pkt[IP].dst else 0,
            'wrong_fragment': 1 if pkt[IP].frag else 0,
            'urgent': 1 if TCP in pkt and pkt[TCP].flags.U else 0,
            'hot': 0,
            'num_failed_logins': 0,
            'logged_in': 0,
            'num_compromised': 0,
            'root_shell': 0,
            'su_attempted': 0,
            'num_root': 0,
            'num_file_creations': 0,
            'num_shells': 0,
            'num_access_files': 0,
            'num_outbound_cmds': 0,
            'is_host_login': 0,
            'is_guest_login': 0,
            'count': 1,
            'srv_count': 1,
            'serror_rate': 0,
            'srv_serror_rate': 0,
            'rerror_rate': 0,
            'srv_rerror_rate': 0,
            'same_srv_rate': 0,
            'diff_srv_rate': 0,
            'srv_diff_host_rate': 0,
            'dst_host_count': 1,
            'dst_host_srv_count': 1,
            'dst_host_same_srv_rate': 0,
            'dst_host_diff_srv_rate': 0,
            'dst_host_same_src_port_rate': 0,
            'dst_host_srv_diff_host_rate': 0,
            'dst_host_serror_rate': 0,
            'dst_host_srv_serror_rate': 0,
            'dst_host_rerror_rate': 0,
            'dst_host_srv_rerror_rate': 0
        }
        
        # Add packet to queue for analysis
        try:
            self.packet_queue.put_nowait(packet)
        except queue.Full:
            pass
    
    def _get_protocol_type(self, pkt):
        """Determine the protocol type of the packet"""
        if TCP in pkt:
            return 'tcp'
        elif UDP in pkt:
            return 'udp'
        elif ICMP in pkt:
            return 'icmp'
        return 'other'
    
    def _get_service(self, pkt):
        """Determine the service based on port numbers"""
        if TCP in pkt:
            dport = pkt[TCP].dport
            if dport == 80 or dport == 443:
                return 'http'
            elif dport == 21:
                return 'ftp'
            elif dport == 22:
                return 'ssh'
            elif dport == 23:
                return 'telnet'
            elif dport == 25:
                return 'smtp'
        return 'other'
    
    def _get_tcp_flags(self, pkt):
        """Get TCP flags as a string"""
        if TCP in pkt:
            flags = pkt[TCP].flags
            if flags.S and flags.F:
                return 'SF'
            elif flags.S:
                return 'S0'
            elif flags.R:
                return 'REJ'
            elif flags.F:
                return 'SF'
        return 'OTH'
    
    def analyze_packet(self, packet):
        """Analyze a single packet using the trained model"""
        # Convert packet to DataFrame
        df = pd.DataFrame([packet])
        
        # Prepare features - ensure same order as training data
        numerical_columns = [
            'duration', 'src_bytes', 'dst_bytes', 'land', 'wrong_fragment',
            'urgent', 'hot', 'num_failed_logins', 'logged_in', 'num_compromised',
            'root_shell', 'su_attempted', 'num_root', 'num_file_creations',
            'num_shells', 'num_access_files', 'num_outbound_cmds', 'is_host_login',
            'is_guest_login', 'count', 'srv_count', 'serror_rate', 'srv_serror_rate',
            'rerror_rate', 'srv_rerror_rate', 'same_srv_rate', 'diff_srv_rate',
            'srv_diff_host_rate', 'dst_host_count', 'dst_host_srv_count',
            'dst_host_same_srv_rate', 'dst_host_diff_srv_rate',
            'dst_host_same_src_port_rate', 'dst_host_srv_diff_host_rate',
            'dst_host_serror_rate', 'dst_host_srv_serror_rate',
            'dst_host_rerror_rate', 'dst_host_srv_rerror_rate'
        ]
        
        # One-hot encode categorical features
        df_categorical = pd.get_dummies(df[self.categorical_columns], columns=self.categorical_columns)
        
        # Ensure all training categorical columns are present and in correct order
        for col in self.train_categorical_columns:
            if col not in df_categorical.columns:
                df_categorical[col] = 0
        df_categorical = df_categorical.reindex(columns=self.train_categorical_columns, fill_value=0)
        
        # Scale numerical features
        df_numerical = df[numerical_columns]
        df_numerical_scaled = self.scaler.transform(df_numerical)
        
        # Combine numerical and categorical features
        X = np.hstack((df_numerical_scaled, df_categorical.values))
        X = X.reshape(1, -1)  # Ensure 2D array for prediction
        
        # Make prediction
        prediction = self.model.predict(X)
        probability = self.model.predict_proba(X)
        
        # Update statistics
        self.total_packets += 1
        if prediction[0] == 1:
            self.anomaly_count += 1
        
        # Store result
        result = {
            'timestamp': datetime.now(),
            'is_anomaly': bool(prediction[0]),
            'confidence': float(max(probability[0])),
            'packet_data': packet
        }
        self.packet_history.append(result)
        
        # Keep only last 1000 packets in history
        if len(self.packet_history) > 1000:
            self.packet_history.pop(0)
        
        return result
    
    def get_statistics(self):
        """Get current monitoring statistics"""
        return {
            'total_packets': self.total_packets,
            'anomaly_count': self.anomaly_count,
            'detection_rate': self.anomaly_count / self.total_packets if self.total_packets > 0 else 0
        }
    
    def get_recent_packets(self, limit=100):
        """Get most recent packet history"""
        # Process any packets in the queue
        while not self.packet_queue.empty():
            try:
                packet = self.packet_queue.get_nowait()
                result = self.analyze_packet(packet)
            except queue.Empty:
                break
        
        return self.packet_history[-limit:] if self.packet_history else []