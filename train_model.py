# train_model.py
import os
import numpy as np
import pandas as pd
import tensorflow as tf
from sklearn.model_selection import train_test_split

from ai_model import build_cnn_lstm_model
from config import SEQ_LENGTH

# Suppress TF logs
os.environ['TF_CPP_MIN_LOG_LEVEL'] = '2'

def retrain_ai_on_real_data():
    print("==================================================")
    print("     SENTINEL AI: REAL DATA RETRAINING MODULE     ")
    print("==================================================")
    
    # 1. Look for the real forensic CSV you exported from the UI
    # (Make sure you name the file 'training_data.csv' after you export and check it)
    file_name = 'training_data.csv'
    
    if not os.path.exists(file_name):
        print(f"[ERROR] Could not find '{file_name}'.")
        print("-> Please go to your Sentinel UI, click 'EXPORT FORENSIC CSV',")
        print("-> ensure the 'is_attack' column is correct, and save it in this folder")
        print(f"-> as '{file_name}'.")
        return

    print(f"[SYSTEM] Loading your real forensic data from {file_name}...")
    df = pd.read_csv(file_name)
    
    # 2. Translate Human-Readable Database columns into AI Math Features
    # The AI expects 8 features scaled between 0 and 1
    features = []
    labels = df['is_attack'].values
    
    for index, row in df.iterrows():
        # Re-create the scaling logic from ids_engine.py
        protocol_scaled = float(row['protocol']) / 255.0 if str(row['protocol']).isdigit() else 0.02
        length_scaled = float(row['packet_length']) / 65535.0
        tcp_flags_scaled = 0.0 # Defaulting to 0 since we didn't save raw flags to DB
        
        # Rebuild the 8-feature vector
        vector = [protocol_scaled, length_scaled, tcp_flags_scaled, 0.0, 0.0, 0.0, 0.0, 0.0]
        features.append(vector)
        
    features = np.array(features)

    # 3. Convert flat rows into sliding temporal windows for the LSTM
    print(f"[SYSTEM] Formatting data into CNN-LSTM time sequences (Window: {SEQ_LENGTH})...")
    xs, ys = [], []
    # If you have less than 20 packets logged, the AI can't make a sequence yet!
    if len(features) < SEQ_LENGTH:
        print(f"[ERROR] Not enough data! You only have {len(features)} logged packets.")
        print(f"        The AI needs at least {SEQ_LENGTH} packets to learn a sequence.")
        return

    for i in range(len(features) - SEQ_LENGTH):
        xs.append(features[i:(i + SEQ_LENGTH)])
        ys.append(1 if sum(labels[i:(i + SEQ_LENGTH)]) > 0 else 0)
        
    X = np.array(xs)
    y = np.array(ys)

    # 4. Split your real data: 80% to train the AI, 20% to test the AI
    print("[SYSTEM] Splitting data into Training and Testing sets...")
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

    # 5. Save the 20% Test Data so the GUI's "Accuracy Report" button can grade it later
    print("[SYSTEM] Saving 20% of data to 'test_data.csv' for the GUI Accuracy Report...")
    # Flatten it back to 2D just for saving
    test_export = []
    for i in range(len(X_test)):
        # Grab the last packet in the window to represent the sequence
        row = list(X_test[i][-1]) 
        row.append(y_test[i])
        test_export.append(row)
        
    df_test = pd.DataFrame(test_export, columns=['protocol', 'length', 'tcp_flags', 'f4', 'f5', 'f6', 'f7', 'f8', 'is_attack'])
    df_test.to_csv('test_data.csv', index=False)

    # 6. Train the AI!
    print("[SYSTEM] Building CNN-LSTM Brain...")
    model = build_cnn_lstm_model()

    print("[SYSTEM] Commencing AI Training. Please wait...")
    model.fit(
        X_train, y_train, 
        validation_data=(X_test, y_test),
        epochs=10, 
        batch_size=16
    )

    # 7. Save the new, smarter brain over the old one
    model.save_weights('sentinel.weights.h5')
    print("==================================================")
    print("[SUCCESS] AI has been retrained on YOUR real data!")
    print("[SUCCESS] New 'sentinel.weights.h5' saved.")
    print("-> You can now restart your Sentinel UI and click 'Generate Accuracy Report'.")
    print("==================================================")

if __name__ == "__main__":
    retrain_ai_on_real_data()