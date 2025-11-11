from flask import Flask, request, jsonify
from modules.input_layer import extract_iocs
from modules.osint_coll import collect_osint_data
from modules.normalize import normalize_osint_data

app = Flask(__name__)


@app.route("/health", methods=["GET"])
def health_check():
	return jsonify({"status": "ok"}), 200


@app.route("/extract", methods=["POST"])
def extract():
	data = request.get_json()
	text = data.get("text", "")
	iocs = extract_iocs(text)
	return jsonify({"iocs": iocs})


@app.route("/analyze", methods=["POST"])
def analyze():
	data = request.get_json()
	text = data.get("text", "")
	iocs = extract_iocs(text)

	osint_results = collect_osint_data(iocs)
	# normalize_osint_data expects a pipeline-like dict with key "osint_results"
	pipeline_like = {"osint_results": osint_results}
	normalized_pipeline = normalize_osint_data(pipeline_like)
	normalized_data = normalized_pipeline.get("normalized_results")

	return jsonify({
		"iocs": iocs,
		"osint_results": osint_results,
		"normalized_data": normalized_data
	})


if __name__ == "__main__":
	app.run(host="0.0.0.0", port=5000, debug=True)

