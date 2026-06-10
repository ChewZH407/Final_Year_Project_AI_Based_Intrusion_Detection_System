import os
import numpy as np
import pandas as pd
import tensorflow as tf
from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support
import matplotlib.pyplot as plt
import seaborn as sns

# Suppress TensorFlow logs for a cleaner terminal output
os.environ['TF_CPP_MIN_LOG_LEVEL'] = '2'

# --- CONFIGURATION ---
MODEL_PATH = 'sentinel_weights.h5'  # Or .keras / .pth if using PyTorch (requires adaptation)
DATA_PATH = 'test_data.csv'
LABEL_COLUMN = 'is_attack'          # Change this to the name of your label column (0 = Normal, 1 = Attack)
SEQ_LENGTH = 20                     # Must match the time_steps used during training
THRESHOLD = 0.5                     # Probability threshold for binary classification

def create_sequences(features, labels, seq_length):
    """
    Converts 2D tabular data into 3D temporal sequences required by CNN-LSTM.
    Shape changes from (Samples, Features) to (Samples, Time_Steps, Features).
    """
    xs, ys = [], []
    # Slide a window across the dataset
    for i in range(len(features) - seq_length):
        window_features = features[i:(i + seq_length)]
        
        # If any packet in this window is an attack, label the whole sequence as an attack
        # Alternatively, use labels[i + seq_length - 1] to just predict the final packet
        window_label = 1 if sum(labels[i:(i + seq_length)]) > 0 else 0 
        
        xs.append(window_features)
        ys.append(window_label)
        
    return np.array(xs), np.array(ys)

def main():
    print("[SYSTEM] Loading dataset...")
    try:
        df = pd.read_csv(DATA_PATH)
    except FileNotFoundError:
        print(f"[ERROR] Could not find {DATA_PATH}. Please ensure it is in the correct folder.")
        return

    # Separate features and labels
    if LABEL_COLUMN not in df.columns:
        print(f"[ERROR] Label column '{LABEL_COLUMN}' not found in CSV. Available columns: {df.columns.tolist()}")
        return

    y_raw = df[LABEL_COLUMN].values
    X_raw = df.drop(LABEL_COLUMN, axis=1).values

    print(f"[SYSTEM] Formatting data into temporal sequences (Window Size: {SEQ_LENGTH})...")
    X_test, y_test = create_sequences(X_raw, y_raw, SEQ_LENGTH)
    print(f"         Test shape: {X_test.shape}")

    print("[SYSTEM] Loading trained CNN-LSTM model...")
    try:
        model = tf.keras.models.load_model(MODEL_PATH)
    except Exception as e:
        print(f"[ERROR] Failed to load model: {str(e)}")
        return

    print("[SYSTEM] Running inference on test data...")
    # Get raw probabilities
    y_pred_probs = model.predict(X_test, verbose=1)
    
    # Convert probabilities to binary predictions (0 or 1)
    y_pred = (y_pred_probs > THRESHOLD).astype(int).flatten()

    # --- CALCULATE METRICS ---
    accuracy = accuracy_score(y_test, y_pred)
    precision, recall, f1, _ = precision_recall_fscore_support(y_test, y_pred, average='binary')
    
    # Confusion Matrix: tn, fp, fn, tp
    cm = confusion_matrix(y_test, y_pred)
    if cm.shape == (2, 2):
        tn, fp, fn, tp = cm.ravel()
    else:
        # Failsafe if the test set only has 1 class
        tn, fp, fn, tp = 0, 0, 0, 0 
        print("[WARNING] Test set does not contain both Normal and Attack samples.")

    # --- TERMINAL REPORT OUTPUT ---
    print("\n==================================================")
    print("      SENTINEL AI: MODEL EVALUATION REPORT")
    print("==================================================")
    print(f" Overall Accuracy : {accuracy * 100:.2f}%")
    print(f" Precision        : {precision * 100:.2f}%  (When it flags an attack, how often is it right?)")
    print(f" Recall           : {recall * 100:.2f}%  (Out of all real attacks, how many did it catch?)")
    print(f" F1-Score         : {f1 * 100:.2f}%")
    print("--------------------------------------------------")
    print(" CONFUSION MATRIX BREAKDOWN:")
    print(f" True Positives (TP) : {tp:<6} (Correctly blocked attacks)")
    print(f" True Negatives (TN) : {tn:<6} (Correctly allowed normal traffic)")
    print(f" False Positives(FP) : {fp:<6} (False Alarms - Normal flagged as attack)")
    print(f" False Negatives(FN) : {fn:<6} (Missed Attacks - Danger!)")
    print("==================================================\n")

    # --- GENERATE REPORT CHART ---
    print("[SYSTEM] Generating Confusion Matrix image for project report...")
    plt.figure(figsize=(7, 5))
    sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', cbar=False,
                xticklabels=['Predicted Normal', 'Predicted Attack'],
                yticklabels=['Actual Normal', 'Actual Attack'])
    
    plt.title('CNN-LSTM Intrusion Detection Confusion Matrix', pad=20, fontsize=14)
    plt.ylabel('True Label', fontsize=12)
    plt.xlabel('Predicted Label', fontsize=12)
    plt.tight_layout()
    
    chart_filename = 'confusion_matrix_report.png'
    plt.savefig(chart_filename, dpi=300) # Save in high-res for documents
    print(f"[SUCCESS] Chart saved to your folder as '{chart_filename}'")

if __name__ == "__main__":
    main()