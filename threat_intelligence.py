from OTXv2 import OTXv2, IndicatorTypes
import pandas as pd
from datetime import datetime, timedelta
import time
from requests.exceptions import RequestException
import requests

# Constants
OTX_API_KEY = "5bd6146a91c59a0e3155e134e8aa68a3d4c46306cadec32539fd3836bda2a361"
OUTPUT_FILE = "network_threats.csv"
MAX_RETRIES = 2
RETRY_DELAY = 15  # Retry delay in seconds

# Custom API URL
CUSTOM_API_URL = "https://otx.alienvault.com/api/v1/pulses/subscribed"

def fetch_network_threats():
    """Fetch network-related threats from OTX with retry mechanism."""
    retries = 0
    while retries < MAX_RETRIES:
        try:
            otx = OTXv2(OTX_API_KEY)

            # Change the base URL of the OTXv2 session
            otx.api_url = CUSTOM_API_URL  # Set custom base URL

            # Get pulses from the last 7 days
            #since_date = (datetime.now() - timedelta(days=7)).isoformat()
            network_threats = []
            pulse_count = 0

            # Fetch pulses in manageable chunks
            #print(f"Fetching pulses since {since_date}...")
            pulses = otx.getall()

            if not pulses:
                print("No pulses returned.")
                return pd.DataFrame()  # Return empty DataFrame if no pulses

            for pulse in pulses:
                pulse_count += 1
                print(f"Processing pulse {pulse_count}/{len(pulses)}...")

                for indicator in pulse.get("indicators", []):
                    if indicator["type"] in [
                        IndicatorTypes.IPv4,
                        IndicatorTypes.IPv6,
                        IndicatorTypes.DOMAIN,
                        IndicatorTypes.HOSTNAME,
                        IndicatorTypes.URL,
                    ]:
                        threat_data = {
                            "indicator": indicator.get("indicator", ""),
                            "type": indicator.get("type", ""),
                            "description": pulse.get("description", ""),
                            "name": pulse.get("name", ""),
                            "created": pulse.get("created", ""),
                            "modified": pulse.get("modified", ""),
                            "threat_score": indicator.get("threat_score", 0),
                        }
                        network_threats.append(threat_data)

                # Avoid rate limiting with a delay between requests
                time.sleep(0.5)

            # Convert collected data to DataFrame
            if network_threats:
                df = pd.DataFrame(network_threats)
                df.to_csv(OUTPUT_FILE, index=False)
                print(f"Successfully saved {len(df)} network threats to {OUTPUT_FILE}")
                return df
            else:
                print("No network threats were found in the pulses.")
                return pd.DataFrame()

        except RequestException as e:
            retries += 1
            if retries < MAX_RETRIES:
                wait_time = RETRY_DELAY * retries  # Exponential backoff
                print(f"Attempt {retries} failed. Retrying in {wait_time} seconds... Error: {e}")
                time.sleep(wait_time)
            else:
                print(f"Failed to fetch threats after {MAX_RETRIES} attempts. Error: {e}")
                return None

        except Exception as e:
            retries += 1
            if retries < MAX_RETRIES:
                wait_time = RETRY_DELAY * retries
                print(f"Unexpected error: {e}. Retrying in {wait_time} seconds...")
                time.sleep(wait_time)
            else:
                print(f"Unexpected error after {MAX_RETRIES} retries: {e}")
                return None

if __name__ == "__main__":
    print("Fetching network threats from OTX...")
    threats_df = fetch_network_threats()
    if threats_df is not None and not threats_df.empty:
        print("\nSample of collected threats:")
        print(threats_df.head())
    else:
        print("No data retrieved or there was an error.")
