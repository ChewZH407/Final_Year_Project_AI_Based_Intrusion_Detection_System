# database_manager.py
import csv
import sqlite3
from datetime import datetime

DB_NAME = 'sentinel_ids_extended.db'

def initialize_database(logger=None):
    """Creates the 4 distinct, linked tables for comprehensive system logging."""
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        
        cursor.execute('''CREATE TABLE IF NOT EXISTS threat_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, src_ip TEXT, 
            dest_ip TEXT, protocol TEXT, packet_length INTEGER, anomaly_score REAL, assigned_label TEXT)''')
            
        cursor.execute('''CREATE TABLE IF NOT EXISTS network_baselines (
            id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, average_packet_rate REAL, 
            peak_bandwidth_bytes INTEGER, active_device_count INTEGER, network_health_status TEXT)''')
            
        cursor.execute('''CREATE TABLE IF NOT EXISTS system_performance (
            id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, cpu_usage_percent REAL, 
            memory_usage_mb REAL, model_inference_latency_ms REAL, packets_dropped_count INTEGER)''')
            
        cursor.execute('''CREATE TABLE IF NOT EXISTS configuration_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, model_version_string TEXT, 
            classification_threshold REAL, active_nic_interface TEXT, modified_by_user TEXT)''')
        
        conn.commit()
        if logger: logger.success("DATABASE", "Extended SQLite schema initialized successfully.")
    except sqlite3.Error as e:
        if logger: logger.error("DATABASE", f"Initialization failed: {e}")
    finally:
        if conn: conn.close()

def db_log_threat(logger, src_ip, dest_ip, protocol, pkt_len, score, label):
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        cursor.execute('''INSERT INTO threat_logs (timestamp, src_ip, dest_ip, protocol, packet_length, anomaly_score, assigned_label)
            VALUES (?, ?, ?, ?, ?, ?, ?)''', (ts, src_ip, dest_ip, protocol, pkt_len, score, label))
        conn.commit()
        if logger: logger.success("DATABASE", "Threat record committed.")
    except sqlite3.Error as e:
        if logger: logger.error("DATABASE", f"Failed to log threat: {e}")
    finally:
        if conn: conn.close()

def db_log_configuration_audit(logger, version, threshold, interface, user):
    """Records any changes made to settings (Thresholds, Interfaces, etc)."""
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        cursor.execute('''INSERT INTO configuration_audit (timestamp, model_version_string, classification_threshold, active_nic_interface, modified_by_user)
            VALUES (?, ?, ?, ?, ?)''', (ts, version, threshold, interface, user))
        conn.commit()
        if logger: logger.success("DATABASE", "Configuration audit logged.")
    except sqlite3.Error as e:
        if logger: logger.error("DATABASE", f"Failed to log config audit: {e}")
    finally:
        if conn: conn.close()

def export_threat_log_csv(file_destination):
    """Extracts rows from the threat_logs table to a CSV file for forensic export, 
    automatically appending an 'is_attack' column defaulting to 1 for easier AI retraining."""
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM threat_logs")
        rows = cursor.fetchall()
        
        # 1. Get original column names and append the new label column
        headers = [description[0] for description in cursor.description]
        headers.append("is_attack") # <-- NEW COLUMN
        
        # 2. Add the number '1' to the end of every single row
        modified_rows = []
        for row in rows:
            row_list = list(row)    # Convert database tuple to an editable list
            row_list.append(1)      # Default to 1 (True Attack)
            modified_rows.append(row_list)
            
        # 3. Write the modified data to the CSV
        with open(file_destination, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(headers)
            writer.writerows(modified_rows)
            
        return True, "Export successful."
    except Exception as e:
        return False, str(e)
    finally:
        if conn: conn.close()

def db_log_system_performance(cpu, memory, latency, dropped):
    """Records the hardware CPU/RAM usage and AI processing health."""
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        
        cursor.execute('''
            INSERT INTO system_performance (timestamp, cpu_usage_percent, memory_usage_mb, model_inference_latency_ms, packets_dropped_count)
            VALUES (?, ?, ?, ?, ?)
        ''', (ts, cpu, memory, latency, dropped))
        
        conn.commit()
    except sqlite3.Error:
        pass # Silently fail so it doesn't spam the UI if the database is busy
    finally:
        if conn: conn.close()