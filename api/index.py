from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import joblib
import os
import sys

# Ensure current directory is in sys.path
sys.path.append(os.path.dirname(__file__))

try:
    from feature_extraction import analyze_url
except ImportError:
    from .feature_extraction import analyze_url

app = FastAPI(title="Phishing Detection API")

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

def run_analysis(url: str):
    if not url:
        raise HTTPException(status_code=400, detail="URL cannot be empty.")
    try:
        return analyze_url(url, model)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/")
def health_root():
    return {"status": "ok", "message": "Phishing Detection API is operational"}

@app.get("/api")
def health_api():
    return {"status": "ok", "message": "Phishing Detection API is operational"}

@app.post("/api/predict")
def predict_endpoint_1(request: URLRequest):
    return run_analysis(request.url)

@app.post("/predict")
def predict_endpoint_2(request: URLRequest):
    return run_analysis(request.url)
