import os
import queue
import platform
import subprocess
from datetime import datetime
from collections import deque

import customtkinter as ctk
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg

from config import BG_COLOR, CYAN, NEON_GREEN, RED_ALERT, TEXT_COLOR
from ids_engine import IDSEngine
from database_manager import db_log_configuration_audit, export_threat_log_csv

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("dark-blue")

class SentinelUI(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("SENTINEL AI Intrusion Detection")
        self.geometry("1400x850")
        self.configure(fg_color=BG_COLOR)
        
        self.protocol("WM_DELETE_WINDOW", self.on_closing)

        self.active_alert_window = None
        
        # --- NEW: Track which tab the admin is currently looking at ---
        self.current_view = "command_center" 

        # In-Memory Communication Queues for continuous polling
        self.log_queue = queue.Queue()
        self.alert_queue = queue.Queue()
        self.stats_queue = queue.Queue()

        self.engine = IDSEngine(
            gui_log_callback=lambda msg: self.log_queue.put(msg),
            alert_callback=lambda ip, threat, conf: self.alert_queue.put((ip, threat, conf)),
            stats_callback=lambda conf, lat: self.stats_queue.put((conf, lat))
        )

        self._build_sidebar()
        
        # Main container to hold switching frames
        self.main_container = ctk.CTkFrame(self, fg_color=BG_COLOR)
        self.main_container.grid(row=0, column=1, sticky="nsew", padx=20, pady=20)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # Initialize Sub-Views
        self._init_command_center()
        self._init_threat_vectors()
        self._init_neural_net()
        self._init_system_logs()

        # Start continuous backend polling loops
        self.update_live_dashboard_counters()
        self.refresh_alert_feed()
        self.stream_logs_to_terminal()

        # Start on Command Center view
        self.on_command_center_click()

    # ==========================================
    # CORE LAYOUT & SIDEBAR
    # ==========================================
    def _build_sidebar(self):
        sidebar = ctk.CTkFrame(self, fg_color="#161B22", corner_radius=0)
        sidebar.grid(row=0, column=0, sticky="nsew")
        
        lbl_brand = ctk.CTkLabel(sidebar, text="SENTINEL AI", font=ctk.CTkFont(size=24, weight="bold"), text_color=CYAN)
        lbl_brand.pack(pady=(30, 40), padx=20)
        
        ctk.CTkButton(sidebar, text="Command Center", fg_color="transparent", border_width=1, border_color=CYAN, text_color=CYAN, command=self.on_command_center_click).pack(pady=10, padx=20, fill="x")
        ctk.CTkButton(sidebar, text="Threat Vectors", fg_color="transparent", border_width=1, border_color=CYAN, text_color=CYAN, command=self.on_threat_vectors_click).pack(pady=10, padx=20, fill="x")
        ctk.CTkButton(sidebar, text="Neural Net", fg_color="transparent", border_width=1, border_color=CYAN, text_color=CYAN, command=self.on_neural_net_click).pack(pady=10, padx=20, fill="x")
        ctk.CTkButton(sidebar, text="System Logs", fg_color="transparent", border_width=1, border_color=CYAN, text_color=CYAN, command=self.on_system_logs_click).pack(pady=10, padx=20, fill="x")

    def hide_all_frames(self):
        self.frame_cmd_center.pack_forget()
        self.frame_threats.pack_forget()
        self.frame_neural.pack_forget()
        self.frame_logs.pack_forget()

    def ui_log(self, component, level, message):
        ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        self.log_queue.put(f"[{ts}] [{component.upper()}] [{level.upper()}] - {message}")

    # ==========================================
    # ANTI-SPAM POP-UP LOGIC
    # ==========================================
    def trigger_threat_popup(self, ip, threat, conf):
        # --- NEW: If Admin is already on the Threat Vectors tab, SUPPRESS the popup! ---
        if self.current_view == "threat_vectors":
            # If they just clicked Investigate, close the old window cleanly
            if self.active_alert_window and self.active_alert_window.winfo_exists():
                self.active_alert_window.destroy()
            return
        # -------------------------------------------------------------------------------

        if self.active_alert_window is None or not self.active_alert_window.winfo_exists():
            self.active_alert_window = ctk.CTkToplevel(self)
            self.active_alert_window.title("⚠️ CRITICAL THREAT DETECTED")
            self.active_alert_window.geometry("450x250")
            self.active_alert_window.configure(fg_color="#1A0505") 
            self.active_alert_window.attributes("-topmost", True)
            
            ctk.CTkLabel(self.active_alert_window, text="🚨 INTRUSION ALERT 🚨", font=("Arial", 22, "bold"), text_color=RED_ALERT).pack(pady=(15, 10))
            
            self.popup_ip_lbl = ctk.CTkLabel(self.active_alert_window, text=f"Source IP: {ip}", font=("Arial", 16), text_color="white")
            self.popup_ip_lbl.pack(pady=2)
            
            self.popup_threat_lbl = ctk.CTkLabel(self.active_alert_window, text=f"Attack Type: {threat}", font=("Arial", 16), text_color="#FFBB00")
            self.popup_threat_lbl.pack(pady=2)
            
            self.popup_conf_lbl = ctk.CTkLabel(self.active_alert_window, text=f"AI Confidence: {conf*100:.2f}%", font=("Arial", 16), text_color=CYAN)
            self.popup_conf_lbl.pack(pady=2)
            
            btn_frame = ctk.CTkFrame(self.active_alert_window, fg_color="transparent")
            btn_frame.pack(fill="x", pady=20)
            
            ctk.CTkButton(btn_frame, text="DISMISS", width=120, fg_color="#333333", hover_color="#555555", command=self.active_alert_window.destroy).pack(side="left", padx=30)
            
            def investigate_action():
                self.active_alert_window.destroy()
                self.on_threat_vectors_click() # Switches the view and triggers the suppression!
                self.ip_input_field.delete(0, ctk.END)
                self.ip_input_field.insert(0, ip)
                
            ctk.CTkButton(btn_frame, text="INVESTIGATE", width=120, fg_color=RED_ALERT, hover_color="#AA0000", command=investigate_action).pack(side="right", padx=30)
            
        else:
            self.popup_ip_lbl.configure(text=f"Source IP: {ip}")
            self.popup_threat_lbl.configure(text=f"Attack Type: {threat}")
            self.popup_conf_lbl.configure(text=f"AI Confidence: {conf*100:.2f}%")
            self.active_alert_window.lift()

    # ==========================================
    # 1. COMMAND CENTER FUNCTIONS
    # ==========================================
    def _init_command_center(self):
        self.frame_cmd_center = ctk.CTkFrame(self.main_container, fg_color="transparent")
        
        ctk.CTkLabel(self.frame_cmd_center, text="Command Center Dashboard", font=("Arial", 24, "bold"), text_color=TEXT_COLOR).pack(anchor="w", pady=(0, 20))
        
        ctrl_frame = ctk.CTkFrame(self.frame_cmd_center, fg_color="#161B22")
        ctrl_frame.pack(fill="x", pady=10)
        
        self.interface_dropdown = ctk.CTkOptionMenu(ctrl_frame, values=["Default", "Ethernet", "Wi-Fi", "lo"])
        self.interface_dropdown.pack(side="left", padx=20, pady=20)
        
        self.btn_toggle_sys = ctk.CTkButton(ctrl_frame, text="TURN ON IDS ENGINE", font=("Arial", 16, "bold"), fg_color=NEON_GREEN, text_color="black", hover_color="#2ECC10", command=self.toggle_system_state)
        self.btn_toggle_sys.pack(side="right", padx=20, pady=20)
        
        self.var_latency = ctk.StringVar(value="-- ms")
        self.var_cpu = ctk.StringVar(value="Active Polling...")
        
        stats_frame = ctk.CTkFrame(self.frame_cmd_center, fg_color="transparent")
        stats_frame.pack(fill="x", pady=10)
        self._create_stat_card(stats_frame, "Inference Latency", self.var_latency, CYAN).pack(side="left", fill="both", expand=True, padx=10)
        self._create_stat_card(stats_frame, "System Engine Status", self.var_cpu, NEON_GREEN).pack(side="left", fill="both", expand=True, padx=10)

        cmd_log_frame = ctk.CTkFrame(self.frame_cmd_center, fg_color="#161B22")
        cmd_log_frame.pack(fill="both", expand=True, pady=10, padx=10)
        
        cmd_log_header = ctk.CTkFrame(cmd_log_frame, fg_color="transparent")
        cmd_log_header.pack(fill="x", padx=15, pady=10)
        
        ctk.CTkLabel(cmd_log_header, text="Recent System Activity", font=("Arial", 14, "bold"), text_color=TEXT_COLOR).pack(side="left")
        ctk.CTkButton(cmd_log_header, text="EXPORT LOGS (.TXT)", font=ctk.CTkFont(size=11, weight="bold"), fg_color="transparent", border_width=1, border_color=CYAN, text_color=CYAN, height=28, command=self.export_system_logs).pack(side="right")
        
        self.cmd_console = ctk.CTkTextbox(cmd_log_frame, fg_color="#0A0A0A", text_color="#A5D6FF", font=("Consolas", 11))
        self.cmd_console.pack(fill="both", expand=True, padx=15, pady=(0, 15))
        self.cmd_console.configure(state="disabled")

    def on_command_center_click(self):
        self.current_view = "command_center"
        self.hide_all_frames()
        self.frame_cmd_center.pack(fill="both", expand=True)

    def toggle_system_state(self):
        if not self.engine.is_running:
            selected_interface = self.interface_dropdown.get()
            if selected_interface == "Default": selected_interface = None
            
            db_log_configuration_audit(self.engine.logger, "v2.0 CNN-LSTM", self.engine.dynamic_threshold, str(selected_interface), "Admin_GUI")
            
            self.engine.start_sniffing(selected_interface)
            self.btn_toggle_sys.configure(text="TURN OFF IDS ENGINE", fg_color=RED_ALERT, text_color="white", hover_color="#AA0000")
        else:
            self.engine.stop_sniffing()
            self.btn_toggle_sys.configure(text="TURN ON IDS ENGINE", fg_color=NEON_GREEN, text_color="black", hover_color="#2ECC10")

    def update_live_dashboard_counters(self):
        try:
            items_processed = False
            while True:
                conf, latency = self.stats_queue.get_nowait()
                self.var_latency.set(f"{latency:.2f} ms")
                self.var_cpu.set("PROCESSING PACKETS")
                
                self.confidence_history.append(conf)
                self.line_hist.set_ydata(self.confidence_history)
                items_processed = True
        except queue.Empty:
            pass
        finally:
            if items_processed and hasattr(self, 'canvas'):
                self.canvas.draw_idle()
            self.after(500, self.update_live_dashboard_counters)

    def export_system_logs(self):
        filepath = ctk.filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Text Document", "*.txt")], title="Export System Logs")
        if filepath:
            try:
                log_data = self.console.get("0.0", "end")
                with open(filepath, 'w', encoding='utf-8') as f:
                    f.write(log_data)
                self.ui_log("SYSTEM", "SUCCESS", f"Logs safely exported to {filepath}")
            except Exception as e:
                self.ui_log("SYSTEM", "ERROR", f"Failed to export logs: {e}")

    # ==========================================
    # 2. THREAT VECTORS FUNCTIONS
    # ==========================================
    def _init_threat_vectors(self):
        self.frame_threats = ctk.CTkFrame(self.main_container, fg_color="transparent")
        
        header_frame = ctk.CTkFrame(self.frame_threats, fg_color="transparent")
        header_frame.pack(fill="x", pady=(0, 10))
        ctk.CTkLabel(header_frame, text="Threat Vector Analysis", font=("Arial", 24, "bold"), text_color=TEXT_COLOR).pack(side="left")
        ctk.CTkButton(header_frame, text="EXPORT FORENSIC CSV", fg_color="#161B22", border_width=1, border_color=CYAN, command=self.trigger_forensic_export).pack(side="right")
        
        self.alert_scroll = ctk.CTkScrollableFrame(self.frame_threats, fg_color="#161B22")
        self.alert_scroll.pack(fill="both", expand=True, pady=10)

        block_frame = ctk.CTkFrame(self.frame_threats, fg_color="transparent")
        block_frame.pack(fill="x", pady=5)
        
        self.ip_input_field = ctk.CTkEntry(block_frame, placeholder_text="Select an alert above or type an IP to block...")
        self.ip_input_field.pack(side="left", fill="x", expand=True, padx=(0, 10))
        
        self.btn_block = ctk.CTkButton(block_frame, text="BLOCK IP IN FIREWALL", font=ctk.CTkFont(weight="bold"), fg_color=RED_ALERT, hover_color="#AA0000", command=self.handle_block_ip)
        self.btn_block.pack(side="right")

    def on_threat_vectors_click(self):
        self.current_view = "threat_vectors"
        self.hide_all_frames()
        self.frame_threats.pack(fill="both", expand=True)

    def refresh_alert_feed(self):
        try:
            while True:
                ip, threat, conf = self.alert_queue.get_nowait()
                
                self.trigger_threat_popup(ip, threat, conf)

                bg_color = "#331111" if "DoS" in threat else "#333311"
                text_color = RED_ALERT if "DoS" in threat else "#FFFF00"
                
                def fill_block_box(target_ip=ip):
                    self.ip_input_field.delete(0, ctk.END)
                    self.ip_input_field.insert(0, target_ip)

                alert_text = f"[ CONF: {conf*100:.1f}% ] SOURCE: {ip}  |  CLASS: {threat}"
                ctk.CTkButton(self.alert_scroll, text=alert_text, fg_color=bg_color, text_color=text_color, hover_color="#551111", anchor="w", command=fill_block_box).pack(fill="x", pady=2)
        except queue.Empty:
            pass
        finally:
            self.after(500, self.refresh_alert_feed)

    def handle_block_ip(self):
        target_ip = self.ip_input_field.get().strip()
        if not target_ip:
            self.ui_log("SYSTEM", "ERROR", "Cannot block: IP input field is empty.")
            return
            
        self.ui_log("FIREWALL", "WARNING", f"Executing OS-Level block for IP: {target_ip}...")
        
        os_type = platform.system()
        try:
            if os_type == "Windows":
                cmd = f'netsh advfirewall firewall add rule name="SENTINEL_BLOCK_{target_ip}" dir=in action=block remoteip={target_ip}'
                subprocess.run(cmd, shell=True, check=True, stdout=subprocess.DEVNULL)
            elif os_type == "Linux":
                cmd = f'iptables -A INPUT -s {target_ip} -j DROP'
                subprocess.run(cmd, shell=True, check=True)
            
            self.ui_log("FIREWALL", "SUCCESS", f"{target_ip} has been permanently blocked at the OS level.")
        except Exception as e:
            self.ui_log("FIREWALL", "ERROR", f"Command failed. Did you run as Administrator? Error: {e}")
            
        self.ip_input_field.delete(0, ctk.END)

    def trigger_forensic_export(self):
        filepath = ctk.filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV Files", "*.csv")], title="Export Threat Logs")
        if filepath:
            success, msg = export_threat_log_csv(filepath)
            if success:
                self.ui_log("SYSTEM", "SUCCESS", f"Forensic CSV exported successfully to {filepath}")
            else:
                self.ui_log("SYSTEM", "ERROR", f"Export failed: {msg}")

    # ==========================================
    # 3. NEURAL NET FUNCTIONS
    # ==========================================
    def _init_neural_net(self):
        self.frame_neural = ctk.CTkFrame(self.main_container, fg_color="transparent")
        
        settings_frame = ctk.CTkFrame(self.frame_neural, fg_color="#161B22")
        settings_frame.pack(fill="x", pady=10)
        
        ctk.CTkLabel(settings_frame, text="AI Sensitivity Threshold:").pack(side="left", padx=10)
        
        self.slider = ctk.CTkSlider(settings_frame, from_=0.01, to=0.99, command=self.on_threshold_slider_change)
        self.slider.set(0.85)
        self.slider.pack(side="left", fill="x", expand=True, padx=10, pady=15)
        
        ctk.CTkButton(settings_frame, text="GENERATE ACCURACY REPORT", fg_color=CYAN, text_color="black", command=self.display_accuracy_metrics).pack(side="right", padx=10)
        
        self.threshold_entry = ctk.CTkEntry(settings_frame, width=50, justify="center")
        self.threshold_entry.insert(0, "0.85")
        self.threshold_entry.bind("<Return>", self.on_threshold_entry_change) 
        self.threshold_entry.pack(side="right", padx=5)
        
        self.confidence_history = deque([0.0]*50, maxlen=50)
        self.fig, self.ax_hist = plt.subplots(1, 1, figsize=(6, 4), facecolor=BG_COLOR)
        self.fig.tight_layout(pad=3.0)
        self.ax_hist.set_facecolor(BG_COLOR)
        self.ax_hist.set_title("CNN-LSTM Confidence Activation", color=TEXT_COLOR)
        self.ax_hist.tick_params(colors=TEXT_COLOR)
        for spine in self.ax_hist.spines.values(): spine.set_edgecolor('#333333')
        self.ax_hist.set_ylim(0, 1)
        self.line_hist, = self.ax_hist.plot(range(50), self.confidence_history, color=NEON_GREEN)
        
        self.canvas = FigureCanvasTkAgg(self.fig, master=self.frame_neural)
        self.canvas.get_tk_widget().pack(fill="both", expand=True, pady=10)
        
        self.metrics_textbox = ctk.CTkTextbox(self.frame_neural, height=150, fg_color="#0A0A0A", text_color=CYAN)
        self.metrics_textbox.pack(fill="x")

    def on_neural_net_click(self):
        self.current_view = "neural_net"
        self.hide_all_frames()
        self.frame_neural.pack(fill="both", expand=True)

    def on_threshold_slider_change(self, new_value):
        self.engine.dynamic_threshold = float(new_value)
        self.threshold_entry.delete(0, ctk.END)
        self.threshold_entry.insert(0, f"{new_value:.2f}")
        db_log_configuration_audit(None, "v2.0 CNN-LSTM", self.engine.dynamic_threshold, "N/A", "Admin_GUI")
        self.ui_log("SYSTEM", "INFO", f"AI Classification Threshold dynamically updated to {new_value:.2f}")

    def on_threshold_entry_change(self, event):
        try:
            new_value = float(self.threshold_entry.get())
            if new_value < 0.01: new_value = 0.01
            if new_value > 0.99: new_value = 0.99
            
            self.slider.set(new_value)
            self.engine.dynamic_threshold = new_value
            self.threshold_entry.delete(0, ctk.END)
            self.threshold_entry.insert(0, f"{new_value:.2f}")
            db_log_configuration_audit(None, "v2.0 CNN-LSTM", self.engine.dynamic_threshold, "N/A", "Admin_GUI")
            self.ui_log("SYSTEM", "INFO", f"AI Classification Threshold manually entered as {new_value:.2f}")
            self.focus()
            
        except ValueError:
            self.threshold_entry.delete(0, ctk.END)
            self.threshold_entry.insert(0, f"{self.engine.dynamic_threshold:.2f}")
            self.ui_log("SYSTEM", "ERROR", "Invalid threshold input. Must be a decimal number (e.g. 0.85).")
            self.focus()

    def display_accuracy_metrics(self):
        self.ui_log("SYSTEM", "INFO", "Evaluating CNN-LSTM against test dataset...")
        
        # Call the new grading function!
        report = self.engine.run_offline_accuracy_report()
        
        if report is None:
            self.ui_log("SYSTEM", "ERROR", "test_data.csv not found! Please generate it first.")
            return
        
        text = f"--- CNN-LSTM ACCURACY METRICS ---\n"
        text += f"Total Evaluated : {report['Total_Evaluated']}\n"
        text += f"Overall Accuracy: {report['Accuracy']*100:.2f}%\n"
        text += f"Precision       : {report['Precision']*100:.2f}%\n"
        text += f"Recall (Sens.)  : {report['Recall_Sensitivity']*100:.2f}%\n"
        text += f"False Pos. Rate : {report['False_Positive_Rate']*100:.2f}%\n"
        text += f"False Neg. Rate : {report['False_Negative_Rate']*100:.2f}%\n"
        
        self.metrics_textbox.configure(state="normal")
        self.metrics_textbox.delete("0.0", "end")
        self.metrics_textbox.insert("0.0", text)
        self.metrics_textbox.configure(state="disabled")
        
        self.ui_log("SYSTEM", "SUCCESS", "Accuracy report generated.")

    # ==========================================
    # 4. SYSTEM LOGS FUNCTIONS
    # ==========================================
    def _init_system_logs(self):
        self.frame_logs = ctk.CTkFrame(self.main_container, fg_color="transparent")
        
        header = ctk.CTkFrame(self.frame_logs, fg_color="transparent")
        header.pack(fill="x", pady=(0, 10))
        
        ctk.CTkLabel(header, text="Raw System Terminal", font=("Arial", 24, "bold"), text_color=TEXT_COLOR).pack(side="left")
        ctk.CTkButton(header, text="EXPORT LOGS (.TXT)", font=ctk.CTkFont(weight="bold"), fg_color="#161B22", border_width=1, border_color=CYAN, text_color=CYAN, command=self.export_system_logs).pack(side="right")
        
        self.console = ctk.CTkTextbox(self.frame_logs, fg_color="#0A0A0A", text_color="#A5D6FF", font=("Consolas", 12))
        self.console.pack(fill="both", expand=True)
        self.console.configure(state="disabled")
        
        self.ui_log("SYSTEM", "INFO", "SENTINEL OS v2.0 INITIALIZED...")

    def on_system_logs_click(self):
        self.current_view = "system_logs"
        self.hide_all_frames()
        self.frame_logs.pack(fill="both", expand=True)

    def stream_logs_to_terminal(self):
        try:
            while True:
                msg = self.log_queue.get_nowait()
                
                self.console.configure(state="normal")
                self.console.insert("end", f"{msg}\n")
                self.console.see("end")
                self.console.configure(state="disabled")
                
                if hasattr(self, 'cmd_console'):
                    self.cmd_console.configure(state="normal")
                    self.cmd_console.insert("end", f"{msg}\n")
                    self.cmd_console.see("end")
                    self.cmd_console.configure(state="disabled")
                    
        except queue.Empty:
            pass
        finally:
            self.after(200, self.stream_logs_to_terminal)

    # ==========================================
    # UTILITIES
    # ==========================================
    def _create_stat_card(self, parent, title, text_var, color):
        frame = ctk.CTkFrame(parent, fg_color="#161B22", border_width=1, border_color="#333333", height=100)
        ctk.CTkLabel(frame, text=title, font=("Arial", 12), text_color="#888888").pack(pady=(15, 0))
        ctk.CTkLabel(frame, textvariable=text_var, font=("Arial", 24, "bold"), text_color=color).pack(pady=(0, 15))
        return frame

    def on_closing(self):
        if hasattr(self, 'engine'): self.engine.stop_sniffing()
        self.destroy()
        os._exit(0)

if __name__ == "__main__":
    app = SentinelUI()
    app.mainloop()