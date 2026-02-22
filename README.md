# 🎣 Phishing URL Detector

A machine learning-based web application that detects phishing URLs in real time.

##  Overview
Phishing attacks are one of the most common cybersecurity threats today. This project builds a Random Forest classifier trained on real phishing and legitimate URLs to predict whether a given URL is malicious or safe.

##  Technologies Used
- Python
- Scikit-learn (Random Forest Classifier)
- Pandas & NumPy
- Streamlit (Web App)

##  Model Performance
- **Accuracy: 90%** on test data
- Trained on 11,430 real URLs (50% phishing, 50% legitimate)

##  Features Extracted from URLs
- URL length and hostname length
- Presence of IP address instead of domain
- Count of special characters (@, -, _, //, etc.)
- HTTPS usage
- Number of subdomains
- Suspicious TLD detection (.xyz, .tk, .ml etc.)
- Phishing keywords detection (login, verify, secure etc.)
- Shortening service detection (bit.ly, tinyurl etc.)
- Random domain detection
- And many more...

##  How to Run
1. Clone the repository
```
   git clone https://github.com/Luckshita/phishing-url-detector.git
```
2. Install dependencies
```
   pip install pandas scikit-learn numpy streamlit joblib
```
3. Run the app
```
   streamlit run app.py
```

##  How it Works
1. Enter any URL in the input box
2. The app extracts features from the URL
3. The trained ML model analyzes the features
4. Get instant prediction with confidence score

##  Use Case
This tool can be used by SOC analysts and cybersecurity teams to quickly triage suspicious URLs before visiting them.
```

Save it, then run these in the terminal:
```
git add README.md
```
```
git commit -m "Add README"
```
```
git push