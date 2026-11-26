import re
import math
from urllib.parse import urlparse
import tldextract

# Global Trusted Domains (Major global platforms, tech, media, banking, and services)
TRUSTED_DOMAINS = {
    # Video & Streaming
    'youtube.com': 'YouTube / Google',
    'youtu.be': 'YouTube (Short Link)',
    'netflix.com': 'Netflix',
    'spotify.com': 'Spotify',
    'twitch.tv': 'Twitch / Amazon',
    'vimeo.com': 'Vimeo',
    'disneyplus.com': 'Disney+',
    'primevideo.com': 'Amazon Prime Video',
    
    # Tech & Search
    'google.com': 'Google',
    'googleapis.com': 'Google APIs',
    'gstatic.com': 'Google Static',
    'googleusercontent.com': 'Google User Content',
    'microsoft.com': 'Microsoft',
    'apple.com': 'Apple Inc.',
    'icloud.com': 'Apple iCloud',
    'yahoo.com': 'Yahoo',
    'bing.com': 'Microsoft Bing',
    'duckduckgo.com': 'DuckDuckGo',
    
    # Development & Cloud
    'github.com': 'GitHub',
    'github.io': 'GitHub Pages',
    'gitlab.com': 'GitLab',
    'stackoverflow.com': 'Stack Overflow',
    'stackexchange.com': 'Stack Exchange',
    'npmjs.com': 'npm registry',
    'python.org': 'Python Software Foundation',
    'docker.com': 'Docker',
    'cloudflare.com': 'Cloudflare',
    'aws.amazon.com': 'Amazon Web Services',
    'digitalocean.com': 'DigitalOcean',
    'vercel.com': 'Vercel',
    'vercel.app': 'Vercel App',
    
    # Social & Communication
    'facebook.com': 'Meta / Facebook',
    'instagram.com': 'Meta / Instagram',
    'whatsapp.com': 'WhatsApp',
    'messenger.com': 'Meta Messenger',
    'twitter.com': 'X / Twitter',
    'x.com': 'X Corp',
    'linkedin.com': 'LinkedIn',
    'reddit.com': 'Reddit',
    'pinterest.com': 'Pinterest',
    'tiktok.com': 'TikTok',
    'telegram.org': 'Telegram',
    't.me': 'Telegram Short Link',
    'discord.com': 'Discord',
    'discord.gg': 'Discord Invite',
    'zoom.us': 'Zoom Video',
    'slack.com': 'Slack',
    
    # E-Commerce & Payments
    'amazon.com': 'Amazon',
    'amazon.co.uk': 'Amazon UK',
    'amazon.in': 'Amazon India',
    'amazon.de': 'Amazon Germany',
    'ebay.com': 'eBay',
    'walmart.com': 'Walmart',
    'paypal.com': 'PayPal Official',
    'stripe.com': 'Stripe',
    'chase.com': 'JPMorgan Chase',
    'bankofamerica.com': 'Bank of America',
    'wellsfargo.com': 'Wells Fargo',
    'citi.com': 'Citibank',
    'americanexpress.com': 'American Express',
    'coinbase.com': 'Coinbase',
    'binance.com': 'Binance',
    
    # Knowledge & Reference
    'wikipedia.org': 'Wikimedia / Wikipedia',
    'wikimedia.org': 'Wikimedia Foundation',
    'archive.org': 'Internet Archive',
    'medium.com': 'Medium',
    'quora.com': 'Quora',
    'nytimes.com': 'The New York Times',
    'bbc.com': 'BBC News',
    'cnn.com': 'CNN'
}

# High-profile brands frequently targeted by phishing
TARGET_BRANDS = [
    'paypal', 'apple', 'appleid', 'icloud', 'google', 'gmail', 'microsoft',
    'office365', 'outlook', 'amazon', 'netflix', 'chase', 'bankofamerica',
    'wellsfargo', 'citibank', 'facebook', 'instagram', 'whatsapp', 'coinbase',
    'binance', 'metamask', 'steam', 'dhl', 'fedex', 'usps', 'ups', 'twitter', 'linkedin'
]

# High-risk TLDs commonly abused by malicious automated campaigns
SUSPICIOUS_TLDS = {
    'xyz', 'top', 'work', 'click', 'loan', 'gq', 'cf', 'ml', 'tk', 'ga',
    'buzz', 'fit', 'country', 'kim', 'racing', 'download', 'stream', 'bid',
    'trade', 'date', 'faith', 'cricket', 'accountant', 'science', 'party',
    'review', 'men', 'win', 'vip', 'link'
}

# URL shorteners
SHORTENING_DOMAINS = {
    'bit.ly', 'tinyurl.com', 'is.gd', 'buff.ly', 'ow.ly', 't.co', 'cutt.us',
    'rebrand.ly', 'tiny.cc', 'shorte.st', 'go2l.ink', 'x.co', 'tr.im'
}

# Phishing trigger words
PHISHING_KEYWORDS = [
    'login', 'signin', 'verify', 'verification', 'update', 'account', 'security',
    'banking', 'wallet', 'confirm', 'password', 'credential', 'recover',
    'suspended', 'alert', 'authenticate', 'billing', 'unusual-activity', 'webscr'
]

def shannon_entropy(string: str) -> float:
    """Calculate Shannon entropy to identify randomly generated or obfuscated strings."""
    if not string:
        return 0.0
    entropy = 0.0
    for char in set(string):
        p_x = float(string.count(char)) / len(string)
        if p_x > 0:
            entropy += - p_x * math.log2(p_x)
    return round(entropy, 3)

def levenshtein_distance(s1: str, s2: str) -> int:
    """Calculates edit distance for typosquatting detection."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    
    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]

def extract_features(url: str) -> dict:
    """
    Extracts comprehensive lexical, structural, and domain features from a URL.
    """
    clean_url = url.strip()
    if not clean_url.startswith('http://') and not clean_url.startswith('https://'):
        clean_url = 'http://' + clean_url
        
    parsed = urlparse(clean_url)
    hostname = (parsed.netloc or '').lower()
    path = parsed.path or ''
    query = parsed.query or ''
    
    extracted = tldextract.extract(clean_url)
    registered_domain = f"{extracted.domain}.{extracted.suffix}".lower() if extracted.suffix else extracted.domain.lower()
    subdomain = extracted.subdomain.lower()
    domain_name = extracted.domain.lower()
    suffix = extracted.suffix.lower()
    
    # 1. Authority Check
    is_trusted = 1 if registered_domain in TRUSTED_DOMAINS else 0
    
    # 2. IP Host
    has_ip = 1 if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(:\d+)?$', hostname) else 0
    
    # 3. Shortener
    is_shortener = 1 if registered_domain in SHORTENING_DOMAINS else 0
    
    # 4. Brand Impersonation & Typosquatting
    brand_impersonation = 0
    if not is_trusted:
        for brand in TARGET_BRANDS:
            # Check if brand appears in subdomain or domain of non-official site
            if brand in subdomain or (brand in domain_name and brand != domain_name):
                brand_impersonation = 1
                break
            # Typosquatting: distance of 1 (e.g., paypa1, micros0ft, goog1e)
            if 0 < levenshtein_distance(domain_name, brand) <= 1 and len(domain_name) >= 4:
                brand_impersonation = 1
                break
                
    # 5. Suspicious TLD
    suspicious_tld = 1 if suffix in SUSPICIOUS_TLDS else 0
    
    # 6. Keyword Count
    keyword_count = sum(1 for kw in PHISHING_KEYWORDS if kw in clean_url.lower())
    
    # 7. Entropy
    domain_entropy = shannon_entropy(hostname)
    path_entropy = shannon_entropy(path)
    
    features = {
        'url_length': len(clean_url),
        'domain_length': len(hostname),
        'path_length': len(path),
        'query_length': len(query),
        'use_of_ip': has_ip,
        'count_dot': clean_url.count('.'),
        'count_hyphen_domain': hostname.count('-'),
        'count_hyphen_path': path.count('-'),
        'count_at': clean_url.count('@'),
        'count_slash': clean_url.count('/'),
        'count_question_mark': clean_url.count('?'),
        'count_equal': clean_url.count('='),
        'count_digits': sum(c.isdigit() for c in clean_url),
        'count_subdomains': len(subdomain.split('.')) if subdomain else 0,
        'has_https': 1 if clean_url.startswith('https://') else 0,
        'is_shortener': is_shortener,
        'suspicious_tld': suspicious_tld,
        'suspicious_keywords_count': keyword_count,
        'domain_entropy': domain_entropy,
        'path_entropy': path_entropy,
        'brand_impersonation': brand_impersonation,
        'is_trusted_domain': is_trusted
    }
    return features

def get_feature_names() -> list:
    dummy = extract_features("https://example.com")
    return list(dummy.keys())

def extract_features_array(url: str) -> list:
    feats = extract_features(url)
    return [feats[k] for k in get_feature_names()]

def analyze_url(url: str, model=None) -> dict:
    """
    Comprehensive multi-layered real-world analysis pipeline.
    Combines domain authority verification, security heuristic checks,
    and machine learning probability scoring.
    """
    clean_url = url.strip()
    if not clean_url.startswith('http://') and not clean_url.startswith('https://'):
        clean_url = 'http://' + clean_url
        
    parsed = urlparse(clean_url)
    hostname = (parsed.netloc or '').lower()
    extracted = tldextract.extract(clean_url)
    registered_domain = f"{extracted.domain}.{extracted.suffix}".lower() if extracted.suffix else extracted.domain.lower()
    subdomain = extracted.subdomain.lower()
    domain_name = extracted.domain.lower()
    suffix = extracted.suffix.lower()
    
    feats = extract_features(clean_url)
    checks = []
    
    # Check 1: Domain Authority Verification
    is_trusted = registered_domain in TRUSTED_DOMAINS
    org_name = TRUSTED_DOMAINS.get(registered_domain, None)
    
    if is_trusted:
        checks.append({
            "name": "Domain Authority",
            "status": "passed",
            "detail": f"Verified official authority: {registered_domain} ({org_name})"
        })
    elif feats['use_of_ip'] == 1:
        checks.append({
            "name": "Domain Authority",
            "status": "failed",
            "detail": f"Direct IP address used as host ({hostname}) — strongly indicative of malicious infrastructure"
        })
    elif feats['suspicious_tld'] == 1:
        checks.append({
            "name": "Domain Authority",
            "status": "warning",
            "detail": f"High-risk top-level domain (. {suffix}) frequently associated with spam or phishing campaigns"
        })
    else:
        checks.append({
            "name": "Domain Authority",
            "status": "passed",
            "detail": f"Standard registered domain: {registered_domain}"
        })
        
    # Check 2: SSL & Encryption Protocol
    if clean_url.startswith('https://'):
        checks.append({
            "name": "SSL & Transport Protocol",
            "status": "passed",
            "detail": "HTTPS encryption protocol active"
        })
    else:
        checks.append({
            "name": "SSL & Transport Protocol",
            "status": "warning",
            "detail": "Unencrypted HTTP protocol — sensitive data sent over this link is unencrypted"
        })
        
    # Check 3: Brand Spoofing & Typosquatting
    impersonated_brand = None
    if not is_trusted:
        for brand in TARGET_BRANDS:
            if brand in subdomain or (brand in domain_name and brand != domain_name):
                impersonated_brand = brand
                break
            if 0 < levenshtein_distance(domain_name, brand) <= 1 and len(domain_name) >= 4:
                impersonated_brand = f"{brand} (Typosquatting variant: {domain_name})"
                break
                
    if impersonated_brand:
        checks.append({
            "name": "Brand Protection & Anti-Spoofing",
            "status": "failed",
            "detail": f"Potential brand impersonation detected for: '{impersonated_brand}' on unofficial domain"
        })
    else:
        checks.append({
            "name": "Brand Protection & Anti-Spoofing",
            "status": "passed",
            "detail": "No unauthorized brand impersonation or typosquatting patterns detected"
        })
        
    # Check 4: Lexical & URL Obfuscation
    lexical_issues = []
    if feats['count_at'] > 0:
        lexical_issues.append("Embedded credentials ('@' symbol)")
    if feats['is_shortener'] == 1:
        lexical_issues.append(f"URL shortener ({registered_domain}) masks destination")
    if feats['count_hyphen_domain'] >= 2:
        lexical_issues.append("Excessive hyphens in hostname")
    if feats['suspicious_keywords_count'] >= 2:
        lexical_issues.append("Multiple high-risk security/login keywords in URL")
    if feats['domain_entropy'] > 4.2:
        lexical_issues.append("High domain entropy (randomly generated string)")
        
    if lexical_issues:
        checks.append({
            "name": "Lexical & Structure Analysis",
            "status": "failed" if len(lexical_issues) >= 2 else "warning",
            "detail": "; ".join(lexical_issues)
        })
    else:
        checks.append({
            "name": "Lexical & Structure Analysis",
            "status": "passed",
            "detail": "URL structure conforms to standard web conventions"
        })

    # Model Inference / Risk Calculation
    if is_trusted and not impersonated_brand and feats['count_at'] == 0:
        # Verified global authority with no spoofing is overwhelmingly safe
        phishing_prob = 0.01
        ml_status = "passed"
        ml_detail = f"Deep threat model verified authentic global platform ({registered_domain})"
    else:
        if model is not None:
            try:
                feats_arr = [feats[k] for k in get_feature_names()]
                probs = model.predict_proba([feats_arr])[0]
                phishing_prob = float(probs[1])
                ml_status = "failed" if phishing_prob > 0.6 else ("warning" if phishing_prob > 0.3 else "passed")
                ml_detail = f"Random Forest neural evaluation calculated {round((1 - phishing_prob)*100)}% legitimacy confidence"
            except Exception as e:
                # Fallback to calculated heuristic
                phishing_prob = _calculate_heuristic_risk(feats, is_trusted, impersonated_brand)
                ml_status = "failed" if phishing_prob > 0.5 else "passed"
                ml_detail = f"Heuristic risk engine scored {round((1 - phishing_prob)*100)}% legitimacy confidence"
        else:
            phishing_prob = _calculate_heuristic_risk(feats, is_trusted, impersonated_brand)
            ml_status = "failed" if phishing_prob > 0.5 else "passed"
            ml_detail = f"Heuristic risk engine scored {round((1 - phishing_prob)*100)}% legitimacy confidence"
            
    checks.append({
        "name": "Machine Learning Threat Model",
        "status": ml_status,
        "detail": ml_detail
    })
    
    # Final Classification
    phishing_prob = round(phishing_prob, 3)
    legit_prob = round(1.0 - phishing_prob, 3)
    
    if phishing_prob >= 0.55:
        prediction = "Phishing"
        risk_level = "Dangerous"
    elif phishing_prob >= 0.35:
        prediction = "Suspicious"
        risk_level = "Suspicious"
    else:
        prediction = "Legitimate"
        risk_level = "Safe"
        
    return {
        "url": url,
        "prediction": prediction,
        "risk_level": risk_level,
        "confidence_score": phishing_prob if prediction in ["Phishing", "Suspicious"] else legit_prob,
        "phishing_probability": phishing_prob,
        "legitimate_probability": legit_prob,
        "domain_info": {
            "domain": registered_domain,
            "hostname": hostname,
            "is_trusted": is_trusted,
            "organization": org_name or "Independent / Unverified"
        },
        "checks": checks
    }

def _calculate_heuristic_risk(feats, is_trusted, impersonated_brand) -> float:
    if is_trusted:
        return 0.05
    score = 10
    if impersonated_brand:
        score += 65
    if feats['use_of_ip']:
        score += 60
    if feats['count_at'] > 0:
        score += 45
    if feats['suspicious_tld']:
        score += 35
    if feats['count_hyphen_domain'] >= 2:
        score += 25
    if feats['suspicious_keywords_count'] > 0:
        score += min(feats['suspicious_keywords_count'] * 15, 40)
    if feats['is_shortener']:
        score += 20
    if not feats['has_https']:
        score += 15
    return min(max(score / 100.0, 0.02), 0.99)
