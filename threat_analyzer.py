from ioc_detector import IOCDetector


class ThreatAnalyzer:

    def __init__(self):
        self.detector = IOCDetector()

    def analyze_indicators(self, indicators):

        results = []

        for indicator in indicators:
            result = self.detector.check_indicator(indicator)
            results.append(result)

        return results

    def generate_report(self, results):

        malicious = 0
        benign = 0
        unknown = 0

        for result in results:
            status = result["status"]

            if status == "Malicious":
                malicious += 1
            elif status == "Benign":
                benign += 1
            else:
                unknown += 1

        print("\nTHREAT INTELLIGENCE REPORT")
        print("=" * 40)
        print("Total Indicators:", len(results))
        print("Malicious:", malicious)
        print("Benign:", benign)
        print("Unknown:", unknown)
        print("=" * 40)

        return results


if __name__ == "__main__":

    analyzer = ThreatAnalyzer()

    test_indicators = [
        "192.0.2.10",
        "198.51.100.25",
        "203.0.113.50",
        "example.com",
        "unknown.com"
    ]

    results = analyzer.analyze_indicators(test_indicators)

    analyzer.generate_report(results)
    