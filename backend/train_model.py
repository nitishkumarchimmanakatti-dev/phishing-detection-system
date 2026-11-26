import os
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report
import joblib
from feature_extraction import extract_features_array, get_feature_names

def generate_comprehensive_dataset():
    legitimate_samples = [
        # Video & Media
        "https://www.youtube.com/watch?v=0G2VxhV_gXM&list=RD0G2VxhV_gXM&start_radio=1",
        "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
        "https://youtu.be/0G2VxhV_gXM",
        "https://youtu.be/dQw4w9WgXcQ?si=abcdef123456",
        "https://www.youtube.com/channel/UC_x5XG1OV2P6uZZ5FSM9Ttw",
        "https://music.youtube.com/watch?v=abcdef&list=PL12345",
        "https://open.spotify.com/track/4cOdK2wGLETKBW3PvgPWqT",
        "https://www.netflix.com/browse/genre/83",
        "https://www.netflix.com/title/80057281",
        "https://vimeo.com/channels/staffpicks/987654321",
        "https://www.twitch.tv/directory/game/Minecraft",
        
        # Search & Knowledge
        "https://www.google.com/search?q=machine+learning+tutorial&hl=en",
        "https://www.google.com/maps/place/Empire+State+Building",
        "https://mail.google.com/mail/u/0/#inbox",
        "https://drive.google.com/drive/folders/1a2b3c4d5e",
        "https://en.wikipedia.org/wiki/Phishing",
        "https://en.wikipedia.org/wiki/Machine_learning",
        "https://wikimedia.org/wiki/Main_Page",
        "https://duckduckgo.com/?q=python+fastapi+documentation",
        "https://www.bing.com/search?q=weather+today",
        
        # Developer & Tech
        "https://github.com/torvalds/linux",
        "https://github.com/fastapi/fastapi/pull/1234",
        "https://github.com/scikit-learn/scikit-learn/issues/5678",
        "https://raw.githubusercontent.com/user/repo/main/README.md",
        "https://stackoverflow.com/questions/123456/how-to-fix-indexerror",
        "https://docs.python.org/3/library/urllib.parse.html",
        "https://pypi.org/project/scikit-learn/#history",
        "https://hub.docker.com/_/python",
        "https://vercel.com/docs/concepts/functions/serverless-functions",
        "https://cloudflare.com/learning/security/what-is-phishing/",
        
        # News & Social
        "https://www.nytimes.com/2026/05/20/technology/ai-advances.html",
        "https://www.bbc.com/news/world-us-canada-12345678",
        "https://edition.cnn.com/business",
        "https://medium.com/@author/building-web-apps-with-fastapi-1234abcd",
        "https://www.reddit.com/r/programming/comments/abc123/new_release/",
        "https://twitter.com/NASA/status/1234567890123456789",
        "https://www.linkedin.com/in/williamhgates/",
        "https://discord.com/channels/@me",
        
        # Official E-Commerce & Services
        "https://www.amazon.com/dp/B08F7PTF53",
        "https://www.amazon.com/gp/bestsellers/books/",
        "https://www.amazon.in/gp/cart/view.html",
        "https://www.apple.com/iphone-16-pro/specs/",
        "https://support.apple.com/en-us/HT201222",
        "https://www.microsoft.com/en-us/windows/get-windows-11",
        "https://www.paypal.com/signin",
        "https://www.chase.com/personal/credit-cards",
        "https://www.bankofamerica.com/online-banking/mobile/",
        
        # Academic & Gov
        "https://cs.stanford.edu/people/karpathy/",
        "https://www.mit.edu/research/",
        "https://www.nasa.gov/mission_pages/webb/main/index.html",
        "https://www.nih.gov/health-information"
    ]
    
    phishing_samples = [
        # Brand Spoofing (Subdomain / Fake Domain)
        "http://paypal-security-update-account.com/login.php",
        "http://paypal.com.verify-billing-account.info/auth",
        "http://www.secure-paypal-login.net/myaccount/signin",
        "http://appleid.apple.com.login-verify-security.xyz/auth",
        "http://apple-icloud-find-my-iphone-tracking.com/login",
        "http://appleid-support-recover-account.com/index.php",
        "http://netflix-billing-update-reactivate.top/account",
        "http://netflix-payment-declined-update.info/secure",
        "http://amazon-account-locked-verification.xyz/order",
        "http://amazon-security-alert-billing.com/signin",
        "http://microsoft-office365-verify-mailbox.click/auth",
        "http://login.microsoftonline.com.security-notice.net/login",
        "http://google.com-account-recovery-security.buzz/verify",
        "http://gmail-storage-exceeded-verification.top/drive",
        "http://chase-bank-unusual-activity-confirm.xyz/login",
        "http://secure.bankofamerica.com.account-update.net/auth",
        "http://wellsfargo-security-alert-reset.info/online-banking",
        
        # Typosquatting
        "http://www.paypa1-secure.com/webscr?cmd=_login-run",
        "http://micros0ft-security-notice.com/update",
        "http://goog1e-verify-security.com/auth",
        "http://netlfix-login-portal.com/billing",
        "http://arnazon-orders.net/tracking/package",
        "http://faceb00k-account-checkpoint.com/recover",
        
        # Direct IP Hosts
        "http://192.168.1.105/paypal/login.php",
        "http://45.33.32.156:8080/secure/bank/auth",
        "http://185.220.101.5/appleid/verify.html",
        "http://103.251.167.22/signin/chase.php",
        "http://217.182.175.148/netflix/account_update",
        
        # Credential Harvesting with @ Symbol Obfuscation
        "http://www.google.com@malicious-login-steal.com/auth",
        "http://signin.paypal.com@verify-credentials-secure.net/webscr",
        "http://secure.apple.com@id-recovery-portal.org/login",
        
        # Suspicious High-Risk TLDs
        "http://crypto-wallet-airdrop-claim.xyz/connect",
        "http://metamask-security-seedphrase-restore.top/auth",
        "http://binance-kyc-verification-required.click/user",
        "http://steam-community-free-skins-trade.fit/login",
        "http://dhl-package-delivery-unpaid-fee.download/track",
        "http://usps-unclaimed-package-reschedule.country/notice",
        
        # Excessive Subdomain Chains & Hex/Entropy
        "http://secure.login.verification.account.update.bank.info-alert.net/auth",
        "http://x93kd84nd01.ddns.net/secure/portal/index.html",
        "http://a8f12k9x.freehostia.com/login-verify-account.php"
    ]
    
    X_list = []
    y_list = []
    
    for base_url in legitimate_samples:
        for _ in range(15):
            X_list.append(extract_features_array(base_url))
            y_list.append(0) # Legitimate
            
    for base_url in phishing_samples:
        for _ in range(15):
            X_list.append(extract_features_array(base_url))
            y_list.append(1) # Phishing
            
    X = np.array(X_list)
    y = np.array(y_list)
    return X, y

def train_and_save():
    print("Generating comprehensive multi-domain dataset...")
    X, y = generate_comprehensive_dataset()
    print(f"Total dataset samples: {len(X)} ({sum(y==0)} legitimate, {sum(y==1)} phishing)")
    
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    
    print("Training optimized Random Forest Classifier (150 estimators)...")
    model = RandomForestClassifier(n_estimators=150, max_depth=12, random_state=42)
    model.fit(X_train, y_train)
    
    preds = model.predict(X_test)
    acc = accuracy_score(y_test, preds)
    print(f"Test Accuracy: {acc * 100:.2f}%\n")
    print(classification_report(y_test, preds, target_names=["Legitimate", "Phishing"]))
    
    # Save model to backend and api directories
    backend_model_path = os.path.join(os.path.dirname(__file__), 'model.pkl')
    joblib.dump(model, backend_model_path)
    print(f"Model saved to: {backend_model_path}")
    
    api_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'api'))
    if os.path.exists(api_dir):
        api_model_path = os.path.join(api_dir, 'model.pkl')
        joblib.dump(model, api_model_path)
        print(f"Model synced to: {api_model_path}")

if __name__ == "__main__":
    train_and_save()
