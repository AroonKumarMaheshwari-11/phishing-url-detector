import re
from urllib.parse import urlparse

def extract_url_features(raw_url: str) -> dict:
    url = raw_url.strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    domain = parsed.netloc.lower()
    path = parsed.path or ""
    query = parsed.query or ""

    has_ip = 1 if re.search(r"(\d{1,3}\.){3}\d{1,3}", domain) else 0
    is_https = 1 if parsed.scheme == "https" else 0
    subdomains = max(0, domain.count(".") - 1)
    suspicious_words = ["login", "verify", "update", "secure", "account", "banking", "paypal", "signin", "confirm", "wallet"]
    has_suspicious_word = 1 if any(w in url.lower() for w in suspicious_words) else 0
    risky_tlds = (".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".zip", ".click", ".work")
    has_risky_tld = 1 if domain.endswith(risky_tlds) else 0

    return {
        "qty_dot_url": url.count("."),
        "qty_hyphen_url": url.count("-"),
        "qty_underline_url": url.count("_"),
        "qty_slash_url": url.count("/"),
        "qty_questionmark_url": url.count("?"),
        "qty_equal_url": url.count("="),
        "qty_at_url": url.count("@"),
        "qty_and_url": url.count("&"),
        "qty_exclamation_url": url.count("!"),
        "qty_tilde_url": url.count("~"),
        "qty_comma_url": url.count(","),
        "qty_plus_url": url.count("+"),
        "qty_asterisk_url": url.count("*"),
        "qty_hashtag_url": url.count("#"),
        "qty_dollar_url": url.count("$"),
        "qty_percent_url": url.count("%"),
        "length_url": len(url),
        "qty_dot_domain": domain.count("."),
        "qty_hyphen_domain": domain.count("-"),
        "qty_at_domain": domain.count("@"),
        "domain_in_ip": has_ip,
        "domain_length": len(domain),
        "qty_slash_directory": path.count("/"),
        "directory_length": len(path),
        "qty_questionmark_params": query.count("?"),
        "qty_equal_params": query.count("="),
        "qty_and_params": query.count("&"),
        "params_length": len(query),
        "tls_ssl_certificate": is_https,
        "subdomain_count": subdomains,
        "suspicious_keyword": has_suspicious_word,
        "risky_tld": has_risky_tld,
    }
