import streamlit as st
import joblib
import pandas as pd
from urllib.parse import urlparse
import re

# Load model and feature columns
model = joblib.load('phishing_model.pkl')
feature_cols = joblib.load('feature_cols.pkl')

def extract_features(url):
    parsed = urlparse(url)
    hostname = parsed.hostname if parsed.hostname else ''
    path = parsed.path if parsed.path else ''

    features = {}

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
    features['https_token'] = 1 if 'https' in parsed.scheme else 0
    features['http_in_path'] = 1 if 'http' in path else 0
    features['ratio_digits_url'] = sum(c.isdigit() for c in url) / len(url) if url else 0
    features['ratio_digits_host'] = sum(c.isdigit() for c in hostname) / len(hostname) if hostname else 0
    parts = hostname.split('.')
    features['nb_subdomains'] = max(len(parts) - 2, 0)
    features['abnormal_subdomain'] = 1 if features['nb_subdomains'] > 2 else 0
    features['prefix_suffix'] = 1 if '-' in hostname else 0
    suspicious_tlds = ['.xyz', '.tk', '.ml', '.ga', '.cf', '.gq', '.top', '.win', '.loan']
    features['suspecious_tld'] = 1 if any(url.endswith(t) for t in suspicious_tlds) else 0
    features['tld_in_path'] = 1 if any(t in path for t in ['.com', '.org', '.net']) else 0
    features['tld_in_subdomain'] = 1 if len(parts) > 2 and any(t in parts[0] for t in ['.com', '.org', '.net']) else 0
    features['shortening_service'] = 1 if any(s in url for s in ['bit.ly', 'tinyurl', 'goo.gl', 't.co', 'ow.ly', 'is.gd']) else 0
    phish_words = ['login', 'verify', 'secure', 'account', 'update', 'banking', 'confirm', 'password', 'signin', 'ebayisapi', 'webscr']
    features['phish_hints'] = sum(1 for w in phish_words if w in url.lower())
    features['port'] = 1 if parsed.port and parsed.port not in [80, 443] else 0
    features['punycode'] = 1 if 'xn--' in url else 0
    vowels = sum(1 for c in hostname if c in 'aeiou')
    consonants = sum(1 for c in hostname if c.isalpha() and c not in 'aeiou')
    features['random_domain'] = 1 if consonants > 0 and vowels / (vowels + consonants) < 0.3 else 0
    suspicious_ext = ['.exe', '.zip', '.rar', '.php', '.js']
    features['path_extension'] = 1 if any(path.endswith(e) for e in suspicious_ext) else 0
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
    features['char_repeat'] = 1 if re.search(r'(.)\1{3,}', url) else 0
    features['nb_redirection'] = url.count('//')
    features['nb_external_redirection'] = 1 if url.count('http') > 1 else 0

    return pd.DataFrame([[features[col] for col in feature_cols]], columns=feature_cols)

# Page config
st.set_page_config(page_title="Phishing URL Detector", page_icon="🎣", layout="centered")

# Header
st.title("🎣 Phishing URL Detector")
st.markdown("**Protect yourself from malicious URLs using Machine Learning.**")
st.markdown("---")

# Input
url_input = st.text_input("🔗 Enter a URL to analyze:", placeholder="https://www.example.com")

if st.button("🔍 Analyze URL", use_container_width=True):
    if url_input:
        with st.spinner("Analyzing URL..."):
            features = extract_features(url_input)
            prediction = model.predict(features)
            probability = model.predict_proba(features)
            phishing_prob = round(probability[0][list(model.classes_).index('phishing')] * 100, 2)
            legit_prob = round(100 - phishing_prob, 2)

        st.markdown("---")
        st.subheader("🔎 Analysis Result")

        if prediction[0] == 'phishing':
            st.error(f"⚠️ **PHISHING DETECTED** — {phishing_prob}% confidence")
            st.markdown("This URL shows signs of being malicious. **Do not visit it.**")
        else:
            st.success(f"✅ **LEGITIMATE** — {legit_prob}% confidence")
            st.markdown("This URL appears to be safe.")

        # Confidence bar
        st.markdown("### Confidence Breakdown")
        col1, col2 = st.columns(2)
        col1.metric("🟢 Legitimate", f"{legit_prob}%")
        col2.metric("🔴 Phishing", f"{phishing_prob}%")

        # URL details
        st.markdown("### 🔬 URL Details")
        parsed = urlparse(url_input)
        st.write(f"**Domain:** {parsed.hostname}")
        st.write(f"**Protocol:** {parsed.scheme.upper()}")
        st.write(f"**URL Length:** {len(url_input)} characters")
        st.write(f"**Has HTTPS:** {'Yes ✅' if parsed.scheme == 'https' else 'No ⚠️'}")
        st.write(f"**Subdomains:** {max(len(parsed.hostname.split('.')) - 2, 0) if parsed.hostname else 0}")
        st.write(f"**Phishing Keywords Found:** {sum(1 for w in ['login','verify','secure','account','update','banking','confirm','password','signin'] if parsed.hostname and w in url_input.lower())}")

    else:
        st.warning("Please enter a URL first.")

# Footer
st.markdown("---")
st.markdown("*Built with Python, Scikit-learn & Streamlit — Phishing Detection ML Project*")
