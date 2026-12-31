import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
import joblib

def get_model_artifact():
    try:
        return joblib.load("models/live_url_rf.joblib")
    except Exception:
        base_cols = [
            "qty_dot_url", "qty_hyphen_url", "qty_underline_url", "qty_slash_url",
            "qty_questionmark_url", "qty_equal_url", "qty_at_url", "qty_and_url",
            "qty_exclamation_url", "qty_tilde_url", "qty_comma_url", "qty_plus_url",
            "qty_asterisk_url", "qty_hashtag_url", "qty_dollar_url", "qty_percent_url",
            "length_url", "qty_dot_domain", "qty_hyphen_domain", "qty_at_domain",
            "domain_in_ip", "domain_length", "qty_slash_directory", "directory_length",
            "qty_questionmark_params", "qty_equal_params", "qty_and_params",
            "params_length", "tls_ssl_certificate"
        ]
        csv_url = "https://" + "raw." + "githubusercontent" + ".com/GregaVrbancic/Phishing-Dataset/master/dataset_small.csv"
        try:
            df = pd.read_csv(csv_url)
            avail = [c for c in base_cols if c in df.columns]
            clf = RandomForestClassifier(n_estimators=100, max_depth=16, random_state=42, n_jobs=-1)
            clf.fit(df[avail], df["phishing"])
            return {"model": clf, "features": avail}
        except Exception:
            rng = np.random.default_rng(42)
            n = 2000
            legit = np.zeros((n, len(base_cols)))
            phish = np.zeros((n, len(base_cols)))
            legit[:, 16] = rng.integers(15, 55, n)   # length_url
            legit[:, 21] = rng.integers(8, 25, n)    # domain_length
            legit[:, 28] = rng.choice([0, 1], n, p=[0.1, 0.9])  # https
            phish[:, 0] = rng.integers(3, 8, n)      # dots
            phish[:, 1] = rng.integers(2, 7, n)      # hyphens
            phish[:, 6] = rng.choice([0, 1], n, p=[0.7, 0.3])   # @ symbol
            phish[:, 16] = rng.integers(65, 160, n)  # length_url
            phish[:, 20] = rng.choice([0, 1], n, p=[0.75, 0.25]) # IP in domain
            phish[:, 21] = rng.integers(22, 60, n)   # domain_length
            phish[:, 28] = rng.choice([0, 1], n, p=[0.75, 0.25]) # https
            X_syn = np.vstack([legit, phish])
            y_syn = np.array([0] * n + [1] * n)
            clf = RandomForestClassifier(n_estimators=100, max_depth=12, random_state=42)
            clf.fit(X_syn, y_syn)
            return {"model": clf, "features": base_cols}
