import pandas as pd
from sklearn.ensemble import RandomForestClassifier
import joblib

def get_model_artifact():
    try:
        return joblib.load("models/live_url_rf.joblib")
    except Exception:
        host = "https://githubusercontent.com"
        repo = "GregaVrbancic/Phishing-Dataset/master/dataset_small.csv"
        df = pd.read_csv(f"https://{host}/{repo}")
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
        avail = [c for c in base_cols if c in df.columns]
        clf = RandomForestClassifier(n_estimators=100, max_depth=16, random_state=42, n_jobs=-1)
        clf.fit(df[avail], df["phishing"])
        return {"model": clf, "features": avail}

