# ai_model.py
import os
import tensorflow as tf
from config import SEQ_LENGTH, FEATURE_DIM

# Suppress TF Info/Warnings for a cleaner console
os.environ['TF_CPP_MIN_LOG_LEVEL'] = '2'

def build_cnn_lstm_model():
    """Builds the CNN-LSTM architecture for temporal network flow analysis."""
    model = tf.keras.Sequential([
        tf.keras.layers.InputLayer(shape=(SEQ_LENGTH, FEATURE_DIM)),
        tf.keras.layers.Conv1D(filters=32, kernel_size=3, activation='relu', padding='same'),
        tf.keras.layers.MaxPooling1D(pool_size=2),
        tf.keras.layers.LSTM(64, return_sequences=False),
        tf.keras.layers.Dense(32, activation='relu'),
        tf.keras.layers.Dense(1, activation='sigmoid')
    ])
    
    model.compile(optimizer='adam', loss='binary_crossentropy', metrics=['accuracy'])
    
    # In a production environment, you would load your weights here:
    # model.load_weights('sentinel_weights.h5')
    
    return model