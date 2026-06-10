# logger.py
from datetime import datetime

class SystemLogger:
    def __init__(self, ui_callback=None):
        self.ui_callback = ui_callback

    def log(self, component, level, message):
        """Formats and broadcasts internal operational states in real-time."""
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        formatted_message = f"[{timestamp}] [{component.upper()}] [{level.upper()}] - {message}"
        
        # Always output to the console for backend debugging
        print(formatted_message)
        
        # If a GUI callback is attached, send it to the frontend safely
        if self.ui_callback:
            self.ui_callback(formatted_message)

    def info(self, component, message):
        self.log(component, "INFO", message)

    def warning(self, component, message):
        self.log(component, "WARNING", message)

    def error(self, component, message):
        self.log(component, "ERROR", message)

    def success(self, component, message):
        self.log(component, "SUCCESS", message)