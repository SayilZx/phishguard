"""Flask web interface for PhishGuard."""

from functools import lru_cache

from flask import Flask, render_template, request

from phishguard import classify_url, is_valid_url, normalize_url, train_model


app = Flask(__name__)
scan_history = []


@lru_cache(maxsize=1)
def get_trained_model():
    """Train the model once and reuse it for web scans."""
    return train_model()


def feature_breakdown(features, triggers):
    """Create display-ready feature details for the result page."""
    trigger_text = " ".join(triggers).lower()
    return [
        {
            "name": "URL Length",
            "value": features["url_length"],
            "icon": "ruler",
            "flagged": "long url length" in trigger_text,
        },
        {
            "name": "Dot Count",
            "value": features["num_dots"],
            "icon": "circle-dot",
            "flagged": "multiple dots" in trigger_text,
        },
        {
            "name": "IP Address Host",
            "value": "Yes" if features["uses_ip"] else "No",
            "icon": "server",
            "flagged": bool(features["uses_ip"]),
        },
        {
            "name": "URL Shortener",
            "value": "Yes" if features["uses_shortener"] else "No",
            "icon": "scissors",
            "flagged": bool(features["uses_shortener"]),
        },
        {
            "name": "Suspicious Keywords",
            "value": features["suspicious_keyword_count"],
            "icon": "key-round",
            "flagged": "suspicious keywords" in trigger_text,
        },
        {
            "name": "Special Characters",
            "value": features["special_char_count"],
            "icon": "braces",
            "flagged": "special characters" in trigger_text,
        },
        {
            "name": "HTTPS",
            "value": "Used" if features["uses_https"] else "Not used",
            "icon": "lock-keyhole",
            "flagged": not features["uses_https"],
        },
    ]


def remember_scan(url, classification, confidence):
    """Store the five most recent scans for the current server session."""
    scan_history.insert(
        0,
        {
            "url": url,
            "classification": classification,
            "confidence": round(confidence * 100),
        },
    )
    del scan_history[5:]


@app.route("/", methods=["GET", "POST"])
def index():
    """Render the home page and process submitted URLs."""
    result = None
    error = None
    submitted_url = ""

    if request.method == "POST":
        submitted_url = request.form.get("url", "")
        url = normalize_url(submitted_url)

        if not url or not is_valid_url(url):
            error = "Please enter a valid http or https URL."
        else:
            model, feature_columns = get_trained_model()
            classification, confidence, features, triggers = classify_url(
                url, model, feature_columns
            )
            remember_scan(url, classification, confidence)
            submitted_url = ""
            result = {
                "url": url,
                "classification": classification,
                "confidence": round(confidence * 100),
                "features": feature_breakdown(features, triggers),
                "triggers": triggers,
                "is_phishing": classification == "Phishing",
            }

    return render_template(
        "index.html",
        result=result,
        error=error,
        submitted_url=submitted_url,
        history=scan_history,
    )


if __name__ == "__main__":
    app.run(debug=True)
