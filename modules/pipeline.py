import json
from .osint_coll import collect_osint_data
from .normalize import normalize_osint_data

def initialize_json(iocs):
    """
    Initialize the base JSON structure with IoCs.
    """
    return {
        "input_iocs": iocs,
        "enrichment": {},
        "normalized": {},
        "metadata": {
            "version": "1.0",
            "modules_executed": []
        }
    }

def update_json(data, key, new_content):
    """
    Append or merge new data into existing JSON structure.
    """
    # If new_content is a dict and existing is dict, merge. Otherwise assign/replace.
    if key not in data:
        data[key] = None

    if isinstance(new_content, dict):
        if not isinstance(data.get(key), dict):
            data[key] = {}
        data[key].update(new_content)
    else:
        # lists and scalars overwrite/replace the value
        data[key] = new_content

    return data

def run_pipeline(iocs):
    """
    Executes all modules in sequence.
    """
    # Initialize structure
    data = initialize_json(iocs)

    # 1. OSINT Collector Module
    osint_results = collect_osint_data(iocs)
    data = update_json(data, "enrichment", osint_results)
    data["metadata"]["modules_executed"].append("osint_collector")

    # 2. Normalization Module
    # normalize_osint_data expects a pipeline-like dict with key 'osint_results'
    normalized_results = normalize_osint_data({"osint_results": osint_results})
    data = update_json(data, "normalized", normalized_results.get("normalized_results"))
    data["metadata"]["modules_executed"].append("normalization_module")

    # Return final structure
    return data


if __name__ == "__main__":
    # Example run
    input_iocs = ["example.com", "8.8.8.8", "malicious.org"]
    result = run_pipeline(input_iocs)

    print(json.dumps(result, indent=4))
