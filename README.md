# Email Risk Analyzer

A Python utility for offline analysis of synthetic email metadata and raw `.eml` files. It assigns a heuristic score and generates a PDF audit report.

## Run

```powershell
python -m pip install reportlab
python email_analyzer.py
python email_analyzer.py sample.eml --output raw_email_report.pdf
python -m unittest test_analyzer -v
```

## Scoring

SPF/DKIM failure: 2 each; unavailable: 1 each. Reply-To mismatch: 2; Return-Path mismatch: 1; urgent wording: 1 (configurable via `URGENCY_WEIGHT`); unexpected link domain: 3 per distinct domain; attachment present: 1. Low: 0–3; Medium: 4–6; High: 7–9; Critical: 10+.

The supplied CSV contains 80 synthetic records. Expected labels and primary indicator labels are not used to score messages. The report compares predictions with expected labels. Raw email parsing extracts Received and Return-Path headers, authentication result claims and body links. No links are visited and authentication claims are not independently verified. The dataset has no raw bodies or display names, so these cannot be evaluated for CSV records. Domain mismatch and attachment presence are review signals, not proof of phishing. Scores are not probabilities.

Use only authorized, synthetic inputs. Review reports before publishing. The included sample `.eml` is fictional.
