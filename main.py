import json
from modules.pipeline import run_pipeline


if __name__ == "__main__":
	# input_iocs = ["kkinstagram.com", "176.65.149.61", "fine.pcnqs.live"]
	input_iocs = ["fine.pcnqs.live", "iiitkottayam.ac.in", "176.65.149.61"]

	result = run_pipeline(input_iocs)
	print(json.dumps(result, indent=4))
