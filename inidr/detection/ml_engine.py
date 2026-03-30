"""
ML Anomaly Detection module using a PyTorch Autoencoder.
"""
import torch
import torch.nn as nn
import time
import os

os.makedirs("/Users/stanleyshen/iNIDR/models", exist_ok=True)
MODEL_PATH = "/Users/stanleyshen/iNIDR/models/autoencoder.pth"

class FlowAutoencoder(nn.Module):
    def __init__(self, input_dim):
        super(FlowAutoencoder, self).__init__()
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 8),
            nn.ReLU(),
            nn.Linear(8, 4),
            nn.ReLU()
        )
        self.decoder = nn.Sequential(
            nn.Linear(4, 8),
            nn.ReLU(),
            nn.Linear(8, input_dim),
            nn.Sigmoid()
        )

    def forward(self, x):
        encoded = self.encoder(x)
        decoded = self.decoder(encoded)
        return decoded

# Features: [packet_count_scaled, byte_count_scaled, duration_scaled, tcp_flags_len_scaled]
INPUT_DIM = 4 

def load_model():
    model = FlowAutoencoder(INPUT_DIM)
    if os.path.exists(MODEL_PATH):
        try:
            model.load_state_dict(torch.load(MODEL_PATH))
            print(f"[ML] Loaded pretrained Autoencoder from {MODEL_PATH}")
        except Exception as e:
            print(f"[ML] Failed to load model {e}. Using untrained initialized weights.")
    else:
        # Save the initialized model so it exists
        torch.save(model.state_dict(), MODEL_PATH)
        print(f"[ML] Initialized fresh Autoencoder at {MODEL_PATH}")
    model.eval()
    return model

model = load_model()

def check_ml_anomaly(flow_data):
    """
    Check for anomalies based on Autoencoder reconstruction error.
    """
    duration = max(time.time() - flow_data["start_time"], 1.0)
    
    # Simple simplistic scaling for demonstration
    feats = [
        min(flow_data["packet_count"] / 1000.0, 1.0),
        min(flow_data["byte_count"] / 100000.0, 1.0),
        min(duration / 60.0, 1.0),
        min(len(flow_data["tcp_flags"]) / 10.0, 1.0)
    ]
    
    x = torch.tensor(feats, dtype=torch.float32)
    with torch.no_grad():
        reconstructed = model(x)
        loss = torch.nn.functional.mse_loss(reconstructed, x).item()
        
    # High threshold for untrained anomalies, lower for trained.
    if loss > 0.15:
        return True, float(loss)
        
    return False, float(loss)
