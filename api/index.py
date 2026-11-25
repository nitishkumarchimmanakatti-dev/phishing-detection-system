from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import joblib
import os
import sys
import numpy as np

# Ensure current directory is in sys.path
sys.path.append(os.path.dirname(__file__))

try:
    from feature_extraction import extract_features_array, extract_features
except ImportError:
    from .feature_extraction import extract_features_array, extract_features

app = FastAPI(title="Phishing Detection API")

# Enable CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

MODEL_PATH = os.path.join(os.path.dirname(__file__), 'model.pkl')
model = None
try:
    if os.path.exists(MODEL_PATH):
        model = joblib.load(MODEL_PATH)
        print("Model loaded successfully.")
    else:
        print(f"Warning: Model file not found at {MODEL_PATH}")
except Exception as e:
    print(f"Warning: Failed to load model: {e}")

class URLRequest(BaseModel):
    url: str

def heuristic_predict(url: str):
    """Fallback heuristic analysis if model file is unavailable."""
    features = extract_features(url)
    score = 0
    if features.get('use_of_ip', 0) == 1:
        score += 35
    if features.get('count_hyphen_domain', 0) > 1:
        score += 25
    if features.get('count_dot', 0) > 3:
        score += 20
    if features.get('shortening_service', 0) == 1:
        score += 30
    if features.get('count_at', 0) > 0:
        score += 25
    if any(k in url.lower() for k in ['login', 'verify', 'secure', 'account', 'update', 'banking']):
        score += 20
    
    prob = min(max(score / 100.0, 0.05), 0.98)
    prediction = "Phishing" if prob >= 0.5 else "Legitimate"
    return prediction, prob

def run_prediction(url: str):
    if not url:
        raise HTTPException(status_code=400, detail="URL cannot be empty.")
    
    if model is not None:
        try:
            features = extract_features_array(url)
            features_array = np.array(features).reshape(1, -1)
            pred = model.predict(features_array)[0]
            probabilities = model.predict_proba(features_array)[0]
            confidence = float(probabilities[1])
            result = "Phishing" if pred == 1 else "Legitimate"
            return {
                "url": url,
                "prediction": result,
                "confidence_score": confidence,
                "phishing_probability": confidence,
                "legitimate_probability": float(probabilities[0])
            }
        except Exception as e:
            print(f"Model prediction error: {e}, falling back to heuristic")
    
    # Fallback to heuristic
    result, confidence = heuristic_predict(url)
    return {
        "url": url,
        "prediction": result,
        "confidence_score": confidence,
        "phishing_probability": confidence,
        "legitimate_probability": float(1.0 - confidence)
    }

@app.get("/")
def health_root():
    return {"status": "ok", "message": "Phishing Detection API is running"}

@app.get("/api")
def health_api():
    return {"status": "ok", "message": "Phishing Detection API is running"}

@app.post("/api/predict")
def predict_endpoint_1(request: URLRequest):
    return run_prediction(request.url)

@app.post("/predict")
def predict_endpoint_2(request: URLRequest):
    return run_prediction(request.url)
