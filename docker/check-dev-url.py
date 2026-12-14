"""Small local HTTP probe for exercising generated URL arguments."""
import argparse
import sys

import requests

parser = argparse.ArgumentParser()
parser.add_argument("--url", "-u", required=True)
args = parser.parse_args()
try:
    response = requests.get(args.url, timeout=10)
    response.raise_for_status()
except requests.RequestException as error:
    print(f"CRITICAL: {error}")
    sys.exit(2)
print(f"OK: --url {args.url} returned HTTP {response.status_code}")
