"""PhishGuard: a beginner-friendly phishing URL detection CLI tool."""

import argparse
import ipaddress
import re
from pathlib import Path
from urllib.parse import urlparse

import pandas as pd
from sklearn.ensemble import RandomForestClassifier


SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "secure",
    "bank",
    "update",
    "account",
    "password",
    "signin",
]

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rebrand.ly",
    "shorturl.at",
}

SPECIAL_CHARACTER_PATTERN = re.compile(r"[^A-Za-z0-9]")
DATASET_PATH = Path(__file__).with_name("dataset.csv")


def normalize_url(url):
    """Return a stripped URL and add a default scheme when one is missing."""
    cleaned_url = url.strip()
    if not cleaned_url:
        return ""

    if "://" not in cleaned_url:
        cleaned_url = f"http://{cleaned_url}"

    return cleaned_url


def is_valid_url(url):
    """Check whether the URL has a usable scheme and network location."""
    parsed_url = urlparse(url)
    return parsed_url.scheme in {"http", "https"} and bool(parsed_url.netloc)


def hostname_from_url(url):
    """Extract the hostname from a URL in a safe, lowercase format."""
    parsed_url = urlparse(url)
    return (parsed_url.hostname or "").lower()


def uses_ip_address(url):
    """Return 1 when the URL hostname is an IP address, otherwise 0."""
    hostname = hostname_from_url(url)
    try:
        ipaddress.ip_address(hostname)
        return 1
    except ValueError:
        return 0


def uses_url_shortener(url):
    """Return 1 when the hostname matches a known URL shortener, otherwise 0."""
    hostname = hostname_from_url(url)
    return int(hostname in URL_SHORTENERS or hostname.removeprefix("www.") in URL_SHORTENERS)


def find_suspicious_keywords(url):
    """Return suspicious keywords found anywhere in the URL."""
    lowered_url = url.lower()
    found_keywords = [
        (lowered_url.find(keyword), keyword)
        for keyword in SUSPICIOUS_KEYWORDS
        if keyword in lowered_url
    ]
    return [keyword for _, keyword in sorted(found_keywords)]


def extract_features(url):
    """Extract URL-based features used by the Random Forest classifier."""
    parsed_url = urlparse(url)
    suspicious_keywords = find_suspicious_keywords(url)

    return {
        "url_length": len(url),
        "num_dots": url.count("."),
        "uses_ip": uses_ip_address(url),
        "uses_shortener": uses_url_shortener(url),
        "suspicious_keyword_count": len(suspicious_keywords),
        "special_char_count": len(SPECIAL_CHARACTER_PATTERN.findall(url)),
        "uses_https": int(parsed_url.scheme == "https"),
    }


def load_dataset(dataset_path):
    """Load the labeled URL dataset from a CSV file."""
    if not dataset_path.exists():
        raise FileNotFoundError(f"Dataset not found: {dataset_path}")

    return pd.read_csv(dataset_path)


def build_training_table(dataset):
    """Convert dataset URLs into model-ready feature rows and labels."""
    feature_rows = []
    for url in dataset["url"]:
        normalized_url = normalize_url(url)
        feature_rows.append(extract_features(normalized_url))

    features = pd.DataFrame(feature_rows)
    labels = dataset["label"]
    return features, labels


def train_model(dataset_path=DATASET_PATH):
    """Train and return a simple Random Forest classifier."""
    dataset = load_dataset(dataset_path)
    features, labels = build_training_table(dataset)

    model = RandomForestClassifier(
        n_estimators=100,
        random_state=42,
        class_weight="balanced",
    )
    model.fit(features, labels)
    return model, list(features.columns)


def triggered_suspicion_messages(url, features):
    """Create human-readable explanations for suspicious URL features."""
    messages = []
    suspicious_keywords = find_suspicious_keywords(url)

    if suspicious_keywords:
        messages.append(
            "Suspicious keywords found: " + ", ".join(suspicious_keywords)
        )
    if not features["uses_https"]:
        messages.append("HTTPS not used")
    if features["url_length"] >= 40:
        messages.append("Long URL length")
    if features["num_dots"] >= 2 and (
        suspicious_keywords or not features["uses_https"] or features["url_length"] >= 40
    ):
        messages.append("Multiple dots detected")
    if features["uses_ip"]:
        messages.append("IP address used instead of a domain")
    if features["uses_shortener"]:
        messages.append("Known URL shortener used")
    if features["special_char_count"] >= 10:
        messages.append("High number of special characters")

    return messages


def classify_url(url, model, feature_columns):
    """Classify a URL and return the label, confidence, features, and triggers."""
    features = extract_features(url)
    feature_frame = pd.DataFrame([features], columns=feature_columns)

    prediction = model.predict(feature_frame)[0]
    probabilities = model.predict_proba(feature_frame)[0]
    class_index = list(model.classes_).index(prediction)
    confidence = probabilities[class_index]
    triggers = triggered_suspicion_messages(url, features)

    return prediction, confidence, features, triggers


def print_result(url, classification, confidence, triggers):
    """Display the URL classification result clearly in the terminal."""
    print(f"URL: {url}")
    print(f"Classification: {classification}")
    print(f"Confidence Score: {confidence:.0%}")
    print("Triggered Features:")

    if triggers:
        for trigger in triggers:
            print(f"- {trigger}")
    else:
        print("- No suspicious URL features triggered")


def parse_arguments():
    """Parse command-line arguments for the PhishGuard CLI."""
    parser = argparse.ArgumentParser(
        description="PhishGuard analyzes a URL for phishing indicators."
    )
    parser.add_argument("url", help="URL to analyze")
    return parser.parse_args()


def main():
    """Run the PhishGuard command-line workflow."""
    args = parse_arguments()
    url = normalize_url(args.url)

    if not url or not is_valid_url(url):
        print("Error: please provide a valid http or https URL.")
        return

    try:
        model, feature_columns = train_model()
        classification, confidence, _, triggers = classify_url(
            url, model, feature_columns
        )
    except (FileNotFoundError, KeyError, ValueError) as error:
        print(f"Error: unable to analyze URL. {error}")
        return

    print_result(url, classification, confidence, triggers)


if __name__ == "__main__":
    main()
