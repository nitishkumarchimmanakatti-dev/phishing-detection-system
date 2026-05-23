from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel
import joblib
import os
import numpy as np
from feature_extraction import extract_features_array

app = FastAPI(title="Phishing Detection API")

# Enable CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Load the trained model
MODEL_PATH = os.path.join(os.path.dirname(__file__), 'model.pkl')
try:
    model = joblib.load(MODEL_PATH)
except Exception as e:
    print(f"Warning: Model not found at {MODEL_PATH}. Please run train_model.py first.")
    model = None

class URLRequest(BaseModel):
    url: str

@app.get("/")
def read_root():
    return FileResponse(os.path.join(os.path.dirname(__file__), 'static', 'index.html'))
    
# Mount static files for JS and CSS
app.mount("/static", StaticFiles(directory=os.path.join(os.path.dirname(__file__), 'static')), name="static")


@app.post("/api/predict")
def predict_url(request: URLRequest):
    if model is None:
        raise HTTPException(status_code=500, detail="Model is not loaded.")
        
    url = request.url
    if not url:
        raise HTTPException(status_code=400, detail="URL cannot be empty.")
        
    try:
        # Extract features
        features = extract_features_array(url)
        # Reshape for single prediction
        features_array = np.array(features).reshape(1, -1)
        
        # Predict
        prediction = model.predict(features_array)[0]
        probabilities = model.predict_proba(features_array)[0]
        
        # Probability of being phishing (class 1)
        confidence = float(probabilities[1])
        
        result = "Phishing" if prediction == 1 else "Legitimate"
        
        return {
            "url": url,
            "prediction": result,
            "confidence_score": confidence,
            "phishing_probability": confidence,
            "legitimate_probability": float(probabilities[0])
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
