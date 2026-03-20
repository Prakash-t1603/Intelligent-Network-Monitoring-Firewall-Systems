# ML based anomaly detection
import numpy as np
from sklearn.ensemble import IsolationForest

# Train a simple model (in production, train on real data)
model = IsolationForest(contamination=0.02, random_state=42)
training_data = np.random.normal(100, 20, (500, 2))  # [packet_size, port]
model.fit(training_data)

def ml_detect(packet_size, port):
    sample = np.array([[packet_size, port]])
    pred = model.predict(sample)
    return pred[0] == -1