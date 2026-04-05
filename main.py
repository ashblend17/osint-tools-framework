import json
from modules.pipeline import run_pipeline

try:
	from dotenv import load_dotenv
	load_dotenv()
except Exception:
	pass


if __name__ == "__main__":
	# input_iocs = ["kkinstagram.com", "176.65.149.61", "fine.pcnqs.live"]
	input_iocs = ["fine.pcnqs.live", "iiitkottayam.ac.in"]

	result = run_pipeline(input_iocs)
	print(json.dumps(result, indent=4))
