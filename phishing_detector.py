import re

# Common words used in phishing emails
phishing_keywords = [
    "urgent",
    "immediately",
    "verify your account",
    "account suspended",
    "password",
    "click here",
    "bank account",
    "confirm your identity",
    "update your payment",
    "limited time"
]

# Suspicious URL patterns
suspicious_patterns = [
    r"http://",
    r"bit\.ly",
    r"tinyurl",
    r"free-gift",
    r"login-verify"
]


def analyze_email(email_text):

    score = 0
    findings = []

    email_text = email_text.lower()

    # Check for phishing keywords
    for keyword in phishing_keywords:

        if keyword in email_text:
            score += 10

            findings.append(
                f"Suspicious keyword found: {keyword}"
            )

    # Check for suspicious URLs
    for pattern in suspicious_patterns:

        if re.search(pattern, email_text):
            score += 20

            findings.append(
                f"Suspicious URL pattern detected: {pattern}"
            )

    # Determine risk level
    if score >= 50:
        risk = "HIGH RISK"

    elif score >= 20:
        risk = "MEDIUM RISK"

    else:
        risk = "LOW RISK"

    return score, risk, findings


# Main program
print("PHISHING EMAIL DETECTOR")
print("-----------------------")

print("Paste your email below.")
print("Press Enter on an empty line when finished.")  

email = input("Paste your complete email here: ")

score, risk, findings = analyze_email(email)
print("\nAnalysis Results")
print("----------------")

print("Risk Score:", score)
print("Risk Level:", risk)

if findings:

    print("\nSuspicious Indicators:")

    for finding in findings:
        print("-", finding)

else:

    print("\nNo common phishing indicators detected.")