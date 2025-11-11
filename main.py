import json
from modules.pipeline import run_pipeline


if __name__ == "__main__":
	input_iocs = ["example.com", "8.8.8.8", "malicious.org", "user@breach.com"]
	result = run_pipeline(input_iocs)
	print(json.dumps(result, indent=4))
