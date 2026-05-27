# PhishGuard

PhishGuard is a beginner-friendly defensive cybersecurity tool that analyzes a URL and predicts whether it is likely **Phishing** or **Legitimate**.

It includes both a command-line interface and a modern Flask web interface. The detector uses simple URL-based features and a Random Forest classifier trained on a small sample dataset included in this project.

## Why Phishing URL Detection Is Useful

Phishing links are commonly used to trick people into visiting fake login pages, fake account update pages, or other deceptive websites. A URL detector can help learners understand common warning signs in suspicious links and can support defensive security awareness.

## Features Extracted From URLs

PhishGuard extracts these features:

- URL length
- Number of dots
- Whether the URL uses an IP address instead of a domain
- Whether the URL uses a known URL shortener
- Suspicious keywords: `login`, `verify`, `secure`, `bank`, `update`, `account`, `password`, `signin`
- Number of special characters
- Whether HTTPS is used

## Technologies Used

- Python
- pandas
- scikit-learn
- Flask
- Random Forest classifier

## Installation

1. Create and activate a virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate
```

2. Install dependencies:

```bash
pip install -r requirements.txt
```

## Command-Line Usage

Analyze a URL from the terminal:

```bash
python phishguard.py "http://secure-login-bank-update.example.com"
```

You can also analyze legitimate-looking URLs:

```bash
python phishguard.py "https://www.python.org/downloads"
```

## Example Terminal Output

```text
URL: http://secure-login-bank-update.example.com
Classification: Phishing
Confidence Score: 98%
Triggered Features:
- Suspicious keywords found: secure, login, bank, update
- HTTPS not used
- Long URL length
- Multiple dots detected
```

## Web App Usage

Start the Flask web app:

```bash
python app.py
```

Then open this address in your browser:

```text
http://127.0.0.1:5000
```

The web interface includes:

- Dark responsive dashboard design
- URL scan form with animated focus styling
- Large verdict display for **PHISHING** or **LEGITIMATE**
- Animated confidence score ring
- Feature breakdown cards
- Last 5 scan history for the current server session

## Example Web App Scan

Enter this URL in the web form:

```text
http://secure-login-bank-update.example.com
```

Expected result:

```text
Verdict: PHISHING
Confidence: 98%
Triggered features: suspicious keywords, HTTPS not used, long URL length, multiple dots
```

## Limitations

- The included dataset is intentionally small for learning purposes.
- The model uses only URL-based features and does not inspect page content.
- Real phishing detection systems need larger datasets, stronger validation, and ongoing updates.
- A legitimate URL can contain suspicious-looking words, and a phishing URL can be crafted to look clean.

## Ethical Use Disclaimer

PhishGuard is for defensive and educational cybersecurity purposes only. Do not use this project to create phishing pages, collect credentials, evade detection, or support unauthorized activity.
