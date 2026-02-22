import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score
import joblib
from urllib.parse import urlparse
import re

# Load dataset
df = pd.read_csv('dataset_phishing.csv')

def extract_features(url):
    parsed = urlparse(url)
    hostname = parsed.hostname if parsed.hostname else ''
    path = parsed.path if parsed.path else ''
    query = parsed.query if parsed.query else ''
    
    features = {}
    
    # Basic URL features
    features['length_url'] = len(url)
    features['length_hostname'] = len(hostname)
    features['ip'] = 1 if re.match(r'\d+\.\d+\.\d+\.\d+', hostname) else 0
    features['nb_dots'] = url.count('.')
    features['nb_hyphens'] = url.count('-')
    features['nb_at'] = url.count('@')
    features['nb_qm'] = url.count('?')
    features['nb_and'] = url.count('&')
    features['nb_eq'] = url.count('=')
    features['nb_underscore'] = url.count('_')
    features['nb_percent'] = url.count('%')
    features['nb_slash'] = url.count('/')
    features['nb_colon'] = url.count(':')
    features['nb_dollar'] = url.count('$')
    features['nb_space'] = url.count(' ')
    features['nb_www'] = url.count('www')
    features['nb_com'] = url.count('.com')
    features['nb_dslash'] = url.count('//')
    features['nb_star'] = url.count('*')
    features['nb_tilde'] = url.count('~')
    features['nb_comma'] = url.count(',')
    features['nb_semicolumn'] = url.count(';')
    features['nb_or'] = url.count('|')

    # Protocol features
    features['https_token'] = 1 if 'https' in parsed.scheme else 0
    features['http_in_path'] = 1 if 'http' in path else 0

    # Digit ratios
    features['ratio_digits_url'] = sum(c.isdigit() for c in url) / len(url) if url else 0
    features['ratio_digits_host'] = sum(c.isdigit() for c in hostname) / len(hostname) if hostname else 0

    # Subdomain features
    parts = hostname.split('.')
    features['nb_subdomains'] = max(len(parts) - 2, 0)
    features['abnormal_subdomain'] = 1 if features['nb_subdomains'] > 2 else 0
    features['prefix_suffix'] = 1 if '-' in hostname else 0

    # TLD features
    suspicious_tlds = ['.xyz', '.tk', '.ml', '.ga', '.cf', '.gq', '.top', '.win', '.loan']
    features['suspecious_tld'] = 1 if any(url.endswith(t) for t in suspicious_tlds) else 0
    features['tld_in_path'] = 1 if any(t in path for t in ['.com', '.org', '.net']) else 0
    features['tld_in_subdomain'] = 1 if len(parts) > 2 and any(t in parts[0] for t in ['.com', '.org', '.net']) else 0

    # Shortening services
    features['shortening_service'] = 1 if any(s in url for s in ['bit.ly', 'tinyurl', 'goo.gl', 't.co', 'ow.ly', 'is.gd']) else 0

    # Phishing hints
    phish_words = ['login', 'verify', 'secure', 'account', 'update', 'banking', 'confirm', 'password', 'signin', 'ebayisapi', 'webscr']
    features['phish_hints'] = sum(1 for w in phish_words if w in url.lower())

    # Port
    features['port'] = 1 if parsed.port and parsed.port not in [80, 443] else 0

    # Punycode
    features['punycode'] = 1 if 'xn--' in url else 0

    # Random domain detection (high consonant ratio = likely random)
    vowels = sum(1 for c in hostname if c in 'aeiou')
    consonants = sum(1 for c in hostname if c.isalpha() and c not in 'aeiou')
    features['random_domain'] = 1 if consonants > 0 and vowels / (vowels + consonants) < 0.3 else 0

    # Path extension
    suspicious_ext = ['.exe', '.zip', '.rar', '.php', '.js']
    features['path_extension'] = 1 if any(path.endswith(e) for e in suspicious_ext) else 0

    # Word based features
    words = re.split(r'\W+', url)
    words = [w for w in words if w]
    features['length_words_raw'] = len(words)
    features['shortest_words_raw'] = min(len(w) for w in words) if words else 0
    features['longest_words_raw'] = max(len(w) for w in words) if words else 0
    features['avg_words_raw'] = sum(len(w) for w in words) / len(words) if words else 0

    host_words = re.split(r'\W+', hostname)
    host_words = [w for w in host_words if w]
    features['shortest_word_host'] = min(len(w) for w in host_words) if host_words else 0
    features['longest_word_host'] = max(len(w) for w in host_words) if host_words else 0
    features['avg_word_host'] = sum(len(w) for w in host_words) / len(host_words) if host_words else 0

    path_words = re.split(r'\W+', path)
    path_words = [w for w in path_words if w]
    features['shortest_word_path'] = min(len(w) for w in path_words) if path_words else 0
    features['longest_word_path'] = max(len(w) for w in path_words) if path_words else 0
    features['avg_word_path'] = sum(len(w) for w in path_words) / len(path_words) if path_words else 0

    # Char repeat (any char repeating more than 3 times)
    features['char_repeat'] = 1 if re.search(r'(.)\1{3,}', url) else 0

    # Redirection
    features['nb_redirection'] = url.count('//')
    features['nb_external_redirection'] = 1 if url.count('http') > 1 else 0

    return features

# Extract features for all URLs in dataset
print("Extracting features... this may take a minute.")
feature_list = [extract_features(url) for url in df['url']]
X = pd.DataFrame(feature_list)
y = df['status']

# Save feature columns for use in app
feature_cols = X.columns.tolist()
joblib.dump(feature_cols, 'feature_cols.pkl')

# Train
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
model = RandomForestClassifier(n_estimators=100, random_state=42)
model.fit(X_train, y_train)

# Evaluate
y_pred = model.predict(X_test)
print("New Accuracy:", accuracy_score(y_test, y_pred))

# Save model
joblib.dump(model, 'phishing_model.pkl')
print("Model saved successfully!")
