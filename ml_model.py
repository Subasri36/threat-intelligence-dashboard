import re
import ipaddress
from sklearn.ensemble import RandomForestClassifier


class ThreatMLModel:

    def __init__(self):

        # Synthetic training examples for demonstration
        training_data = [
            ("192.0.2.10", 1),
            ("203.0.113.50", 1),
            ("198.51.100.25", 0),
            ("8.8.8.8", 0),
            ("1.1.1.1", 0),
            ("45.67.89.10", 1),
            ("185.20.30.40", 1),
            ("example.com", 0),
            ("google.com", 0),
            ("malware-example.com", 1),
            ("phishing-login.net", 1),
            ("microsoft.com", 0),
            ("secure-bank-login.xyz", 1),
            ("github.com", 0),
            ("suspicious-download.ru", 1),
            ("cloudflare.com", 0),
            ("free-gift-prize.xyz", 1),
            ("wikipedia.org", 0),
            ("unknown-example.net", 0),
            ("fake-update-malware.com", 1)
        ]

        X = [self.extract_features(item) for item, label in training_data]
        y = [label for item, label in training_data]

        self.model = RandomForestClassifier(
            n_estimators=100,
            random_state=42
        )

        self.model.fit(X, y)

    def extract_features(self, indicator):

        indicator = indicator.lower()

        is_ip = 0
        is_private_ip = 0

        try:
            ip = ipaddress.ip_address(indicator)
            is_ip = 1
            is_private_ip = int(ip.is_private)
        except ValueError:
            pass

        suspicious_words = [
            "malware", "phishing", "fake",
            "suspicious", "login", "download",
            "gift", "prize"
        ]

        suspicious_count = sum(
            word in indicator for word in suspicious_words
        )

        return [
            is_ip,
            is_private_ip,
            len(indicator),
            indicator.count("."),
            sum(char.isdigit() for char in indicator),
            suspicious_count
        ]

    def predict_threat(self, indicator):

        features = [self.extract_features(indicator)]

        prediction = self.model.predict(features)[0]
        probability = self.model.predict_proba(features)[0]

        return {
            "indicator": indicator,
            "prediction": "Malicious" if prediction == 1 else "Benign",
            "confidence": round(max(probability) * 100, 2)
        }


if __name__ == "__main__":

    detector = ThreatMLModel()

    test_indicators = [
        "malware-example.com",
        "google.com",
        "phishing-login.net"
    ]

    print("\nMACHINE LEARNING THREAT DETECTION")
    print("=" * 45)

    for item in test_indicators:
        print(detector.predict_threat(item))