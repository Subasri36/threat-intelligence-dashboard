import pandas as pd
from pathlib import Path


class IOCDetector:

    def __init__(self):
        base_dir = Path(__file__).resolve().parent
        csv_file = base_dir / "data" / "sample_iocs.csv"
        self.iocs = pd.read_csv(csv_file)

    def check_indicator(self, value):

        result = self.iocs[
            self.iocs["value"].str.lower() == value.lower()
        ]

        if result.empty:
            return {
                "value": value,
                "status": "Unknown",
                "type": "Unknown",
                "description": "No matching indicator found"
            }

        record = result.iloc[0]

        return {
            "value": value,
            "status": record["label"],
            "type": record["ioc_type"],
            "description": record["description"]
        }

    def get_all_indicators(self):
        return self.iocs.to_dict(orient="records")


if __name__ == "__main__":

    detector = IOCDetector()

    test_indicators = [
        "192.0.2.10",
        "198.51.100.25",
        "203.0.113.50",
        "example.com",
        "unknown.com"
    ]

    print("\nTHREAT INTELLIGENCE IOC SCAN")
    print("=" * 50)

    for indicator in test_indicators:
        result = detector.check_indicator(indicator)
        print(result)