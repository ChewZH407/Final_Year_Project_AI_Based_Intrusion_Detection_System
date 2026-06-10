# config.py

# --- THEME & STYLING ---
BG_COLOR = "#0D1117"
CYAN = "#00FFFF"
NEON_GREEN = "#39FF14"
RED_ALERT = "#FF3333"
TEXT_COLOR = "#FFFFFF"

# --- AI PREPROCESSING PARAMETERS ---
SEQ_LENGTH = 20 # Temporal window size for LSTM (number of packets per inference)
FEATURE_DIM = 8 # Number of features extracted per packet

CLASSIFICATION_THRESHOLD = 0.85