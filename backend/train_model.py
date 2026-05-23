import os
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score
import joblib
from feature_extraction import extract_features_array, get_feature_names

def generate_synthetic_data():
    # A mix of obvious legitimate and phishing URLs to train a simple reliable model for the demo
    legitimate_urls = [
        "https://www.google.com",
        "https://www.wikipedia.org",
        "https://www.amazon.com/dp/B08F7PTF53",
        "https://github.com/torvalds/linux",
        "http://www.nytimes.com/section/world",
        "https://twitter.com/elonmusk",
        "https://www.netflix.com/browse",
        "https://www.reddit.com/r/programming/",
        "https://stackoverflow.com/questions/123/how-to-exit-vim",
        "https://www.microsoft.com/en-us/windows"
    ] * 50 # 500 legitimate
    
    phishing_urls = [
        "http://192.168.1.1/login.php",
        "http://paypal-update-account-info.com/secure",
        "https://bit.ly/3xY8sA",
        "http://www.secure-login.bankofamerica.com-update.info/login",
        "http://amazon.co.uk.verify-account.com/",
        "http://secure-update-appleid.com.apple.com.login.php?id=8374",
        "http://10.0.0.25/admin/config",
        "http://google.com-search-admin.net/",
        "http://login@paypal.com.info.org",
        "https://tinyurl.com/yd3x4v"
    ] * 50 # 500 phishing
    
    data = []
    labels = []
    
    for url in legitimate_urls:
        features = extract_features_array(url)
        data.append(features)
        labels.append(0) # 0 for legitimate
        
    for url in phishing_urls:
        features = extract_features_array(url)
        data.append(features)
        labels.append(1) # 1 for phishing
        
    df = pd.DataFrame(data, columns=get_feature_names())
    df['label'] = labels
    return df

def train_and_save():
    print("Generating synthetic data...")
    df = generate_synthetic_data()
    
    X = df.drop('label', axis=1)
    y = df['label']
    
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    print("Training Random Forest Classifier...")
    model = RandomForestClassifier(n_estimators=100, random_state=42)
    model.fit(X_train, y_train)
    
    predictions = model.predict(X_test)
    accuracy = accuracy_score(y_test, predictions)
    print(f"Model Accuracy: {accuracy * 100:.2f}%")
    
    model_path = os.path.join(os.path.dirname(__file__), 'model.pkl')
    joblib.dump(model, model_path)
    print(f"Model saved to {model_path}")

if __name__ == "__main__":
    train_and_save()
