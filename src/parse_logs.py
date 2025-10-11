import re
import urllib.parse
import os

# This script assumes it's run from the `transformer-waf/` directory
RAW_LOG_FILE = '/Users/rudrasawant/Downloads/WAF_Model/WAF_Model/data/raw/access.log'
PROCESSED_FILE = '/Users/rudrasawant/Downloads/WAF_Model/WAF_Model/data/processed/benign_requests.txt'

def clean_and_convert_logs(log_path, output_path):
    """
    Parses the provided access.log, extracts the full request including the
    body for POST requests, and saves it to a clean text file.
    """
    # Regex to capture the request string (group 1) and the request body (group 2)
    # This is tailored to the log format you provided.
    log_pattern = re.compile(
        r'\"(.*?)\" \d{3} .*? \"(.*?)\"$'
    )

    cleaned_requests = []
    
    print(f"🧹 Starting to process log file: {log_path}")
    
    if not os.path.exists(log_path):
        print(f"❌ Error: Log file not found at '{log_path}'. Please ensure the file exists.")
        return

    with open(log_path, 'r') as file:
        for line in file:
            match = log_pattern.search(line.strip())
            
            if not match:
                continue

            request = match.group(1)
            body = match.group(2)

            # For POST requests, append the decoded body to the request string
            if request.startswith("POST") and body != "-":
                # URL decode the body to get the raw payload
                decoded_body = urllib.parse.unquote_plus(body)
                # Combine them into a single string for the model
                full_request = f"{request} body:{decoded_body}"
            else:
                # For GET requests, the request string is enough
                full_request = request
            
            cleaned_requests.append(full_request)
            
    # Save the cleaned data to the output file
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, 'w') as file:
        for req in cleaned_requests:
            file.write(req + '\n')
            
    print(f"✅ Successfully processed {len(cleaned_requests)} lines.")
    print(f"Clean data saved to: {output_path}")


# --- Run the script ---
if __name__ == "__main__":
    # Ensure you have your 'access.log' in the 'data/raw/' directory
    clean_and_convert_logs(RAW_LOG_FILE, PROCESSED_FILE)