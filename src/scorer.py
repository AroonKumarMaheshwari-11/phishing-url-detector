import re
from urllib.parse import urlparse
import pandas as pd
from src.url_extractor import extract_url_features

TRUSTED_ROOTS = {
    "google.com", "github.com", "microsoft.com", "apple.com", "amazon.com",
    "linkedin.com", "youtube.com", "wikipedia.org", "stackoverflow.com",
    "streamlit.io", "python.org", "openai.com", "kaggle.com", "medium.com",
    "bbc.com", "cnn.com", "nytimes.com", "reddit.com", "twitter.com", "x.com"
}

def compute_calibrated_risk(raw_url: str, clf, feature_cols: list):
    feats = extract_url_features(raw_url)
    row = pd.DataFrame([[feats.get(c, 0) for c in feature_cols]], columns=feature_cols)
    prob_phishing = float(clf.predict_proba(row)[0][1])

    url = raw_url.strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    domain = urlparse(url).netloc.lower().split(":")[0]
    parts = domain.split(".")
    root_domain = ".".join(parts[-2:]) if len(parts) >= 2 else domain

    # Risk signals strictly focused on domain & credential-harvesting patterns
    risk_points = 0.0
    if feats["domain_in_ip"] == 1:
        risk_points += 0.45
    if feats["qty_at_url"] > 0:
        risk_points += 0.35
    if feats["risky_tld"] == 1:
        risk_points += 0.30
    if feats["tls_ssl_certificate"] == 0:
        risk_points += 0.18
    if feats["qty_hyphen_domain"] >= 1:
        risk_points += 0.15 * min(3, feats["qty_hyphen_domain"])
    if feats["subdomain_count"] >= 3:
        risk_points += 0.22
    if feats["suspicious_keyword"] == 1 and root_domain not in TRUSTED_ROOTS:
        risk_points += 0.25
    if feats["length_url"] > 85 and root_domain not in TRUSTED_ROOTS:
        risk_points += 0.12

    if root_domain in TRUSTED_ROOTS and feats["qty_at_url"] == 0 and feats["domain_in_ip"] == 0:
        risk_pct = round(min(18.0, prob_phishing * 15.0), 1)
    elif risk_points == 0.0:
        risk_pct = round(min(28.0, prob_phishing * 28.0), 1)
    else:
        blended = (prob_phishing * 0.35) + risk_points
        risk_pct = min(99.9, round(blended * 100, 1))

    is_phishing = risk_pct >= 50.0
    return is_phishing, risk_pct, feats
