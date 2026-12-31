import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score
from sklearn.model_selection import train_test_split

# Read the exact dataset URL directly from your working phishing_detector.py
with open("phishing_detector.py", "r", encoding="utf-8") as f:
    for line in f:
        if line.strip().startswith("url ="):
            URL = line.split("=", 1)[1].strip().strip('"').strip("'")
            break

print("Downloading dataset from:", URL)
df = pd.read_csv(URL)

BASE_COLS = [
    "qty_dot_url", "qty_hyphen_url", "qty_underline_url", "qty_slash_url",
    "qty_questionmark_url", "qty_equal_url", "qty_at_url", "qty_and_url",
    "qty_exclamation_url", "qty_tilde_url", "qty_comma_url", "qty_plus_url",
    "qty_asterisk_url", "qty_hashtag_url", "qty_dollar_url", "qty_percent_url",
    "length_url", "qty_dot_domain", "qty_hyphen_domain", "qty_at_domain",
    "domain_in_ip", "domain_length", "qty_slash_directory", "directory_length",
    "qty_questionmark_params", "qty_equal_params", "qty_and_params",
    "params_length", "tls_ssl_certificate"
]

available = [c for c in BASE_COLS if c in df.columns]
X = df[available].copy()
y = df["phishing"]

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
clf = RandomForestClassifier(n_estimators=120, max_depth=18, random_state=42, n_jobs=-1)
clf.fit(X_train, y_train)

acc = accuracy_score(y_test, clf.predict(X_test))
print(f"Live-URL Random Forest Accuracy: {acc:.2%}")
joblib.dump({"model": clf, "features": available}, "models/live_url_rf.joblib")
print("Saved models/live_url_rf.joblib successfully!")
