import re
from urllib.parse import urlparse
import tldextract

def extract_features(url):
    """
    Extracts features from a URL for phishing detection.
    Returns a dictionary of features.
    """
    features = {}
    
    # Ensure URL has a scheme for parsing
    if not url.startswith('http://') and not url.startswith('https://'):
        url = 'http://' + url
        
    parsed_url = urlparse(url)
    
    # 1. URL Length
    features['url_length'] = len(url)
    
    # 2. Hostname Length
    features['hostname_length'] = len(parsed_url.netloc)
    
    # 3. Path Length
    features['path_length'] = len(parsed_url.path)
    
    # 4. Use of IP address in domain
    features['use_of_ip'] = 1 if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', parsed_url.netloc) else 0
    
    # 5. Count of '.' in URL
    features['count_dot'] = url.count('.')
    
    # 6. Count of '@' in URL (often used for obfuscation)
    features['count_at'] = url.count('@')
    
    # 7. Count of '-' in domain
    features['count_hyphen_domain'] = parsed_url.netloc.count('-')
    
    # 8. Count of '/' in URL
    features['count_slash'] = url.count('/')
    
    # 9. Count of '?' in URL
    features['count_question_mark'] = url.count('?')
    
    # 10. Count of '=' in URL
    features['count_equal'] = url.count('=')
    
    # 11. Count of digits in URL
    features['count_digits'] = sum(c.isdigit() for c in url)
    
    # 12. Count of letters in URL
    features['count_letters'] = sum(c.isalpha() for c in url)
    
    # 13. HTTPS token in domain
    features['https_in_domain'] = 1 if 'https' in parsed_url.netloc else 0
    
    # 14. Shortening service
    shortening_services = r"bit\.ly|goo\.gl|shorte\.st|go2l\.ink|x\.co|ow\.ly|t\.co|tinyurl|tr\.im|is\.gd|cli\.gs|" \
                          r"yfrog\.com|migre\.me|ff\.im|tiny\.cc|url4\.eu|twit\.ac|su\.pr|twurl\.nl|snipurl\.com|" \
                          r"short\.to|BudURL\.com|ping\.fm|post\.ly|Just\.as|bkite\.com|snipr\.com|fic\.kr|loopt\.us|" \
                          r"doiop\.com|short\.ie|kl\.am|wp\.me|rubyurl\.com|om\.ly|to\.ly|bit\.do|t\.co|lnkd\.in|" \
                          r"db\.tt|qr\.ae|adf\.ly|goo\.gl|bitly\.com|cur\.lv|tinyurl\.com|ow\.ly|bit\.ly|ity\.im|" \
                          r"q\.gs|is\.gd|po\.st|bc\.vc|twitthis\.com|u\.to|j\.mp|buzurl\.com|cutt\.us|u\.bb|yourls\.org|" \
                          r"x\.co|prettylinkpro\.com|scrnch\.me|filoops\.info|vzturl\.com|qr\.net|1url\.com|tweez\.me|v\.gd|" \
                          r"tr\.im|link\.zip\.net"
    features['shortening_service'] = 1 if re.search(shortening_services, parsed_url.netloc) else 0

    return features

def get_feature_names():
    # Returns the list of keys in a consistent order
    dummy = extract_features("http://example.com")
    return list(dummy.keys())

def extract_features_array(url):
    features = extract_features(url)
    return [features[k] for k in get_feature_names()]
