from flask import Flask, render_template, request
from ioc_detector import IOCDetector
from ml_model import ThreatMLModel
from threat_analyzer import ThreatAnalyzer

app = Flask(__name__)

ioc_detector = IOCDetector()
ml_detector = ThreatMLModel()
analyzer = ThreatAnalyzer()


@app.route("/", methods=["GET", "POST"])
def dashboard():
    results = []
    prediction = None

    if request.method == "POST":
        indicator = request.form.get("indicator", "").strip()

        if indicator:
            result = ioc_detector.check_indicator(indicator)
            prediction = ml_detector.predict_threat(indicator)
            results = [result]

    return render_template(
        "index.html",
        results=results,
        prediction=prediction
    )


if __name__ == "__main__":
    app.run(debug=True)