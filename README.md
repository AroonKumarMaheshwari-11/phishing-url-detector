# 🛡️ AI Phishing URL Threat Scanner

🔗 **Live App:** https://phishing-url-detector-fqyzx9elhsounmrzkdeds9.streamlit.app

**Real-time lexical feature extraction & Random Forest threat classification (trained on 58,000+ URLs).**

## ✨ Key Features
- **🔍 Live URL Scanner & Risk Gauge:** Extracts 30+ lexical and structural security signals (IP-in-domain, HTTPS/TLS status, risky TLDs, redirect symbols, subdomain depth) and predicts phishing probability in milliseconds.
- **📂 Batch CSV Scanner:** Upload a CSV file of URLs for bulk threat classification and exportable CSV reports.
- **📊 Model Insights:** Displays Random Forest evaluation metrics (95.8% full-feature accuracy, 90.0% real-time lexical accuracy) and confusion matrix.

## 🛠 Tech Stack
- **Frontend & Visualization:** Python, Streamlit, Plotly
- **Machine Learning:** Scikit-Learn (Random Forest), Pandas, NumPy, Joblib

## 🚀 Run Locally
```bash
git clone https://github.com/AroonKumarMaheshwari-11/phishing-url-detector.git
cd phishing-url-detector
pip install -r requirements.txt
streamlit run app.py
```

## 👤 Author
**Aroon Kumar Maheshwari** — 2nd Year IT Student | AI/ML & Cybersecurity Developer




