import pandas as pd
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.metrics import classification_report
import joblib
from datetime import datetime, timedelta
from OTXv2 import OTXv2
import numpy as np
import requests
import urllib3
import time
from requests.exceptions import ConnectionError, Timeout
from pymongo import MongoClient

# Constants
OTX_API_KEY = "5bd6146a91c59a0e3155e134e8aa68a3d4c46306cadec32539fd3836bda2a361"
OTX_API_URL = "https://otx.alienvault.com/api/v1/pulses/subscribed"
MODEL_FEATURES = ['sport', 'dsport', 'state', 'dur', 'sbytes', 'dbytes',
                 'sttl', 'dttl', 'sloss', 'dloss', 'Sload', 'Dload', 'Spkts',
                 'Dpkts', 'swin', 'dwin', 'stcpb', 'dtcpb', 'smeansz', 'dmeansz',
                 'trans_depth', 'res_bdy_len', 'Sjit', 'Djit', 'Stime', 'Ltime',
                 'Sintpkt', 'Dintpkt', 'tcprtt', 'synack', 'ackdat']

# Initialize MongoDB client
mongo_client = MongoClient('mongodb://localhost:27017/')  # Adjust the URI as needed
db = mongo_client['anomaly-detection']  # Replace with your database name
threat_collection = db['threat_traffic']  # Collection for threat traffic

def fetch_network_threats():
    """Fetch network-related threats from OTX and return structured data."""
    max_retries = 3
    retry_delay = 5  # seconds
    
    try:
        # Create a session with SSL verification disabled
        session = requests.Session()
        session.verify = False
        
        # Suppress only the single warning from urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        
        otx = OTXv2(OTX_API_KEY, server='https://otx.alienvault.com/')
        
        for attempt in range(max_retries):
            try:
                # Get pulses subscribed to in the last 30 days
                since_date = (datetime.now() - timedelta(days=30)).isoformat()
                
                # Use the session for the API call
                response = session.get(
                    f"https://otx.alienvault.com/api/v1/pulses/subscribed?modified_since={since_date}",
                    headers={'X-OTX-API-KEY': OTX_API_KEY}
                )
                
                # Check if the request was successful
                response.raise_for_status()
                
                # Print response details for debugging
                print(f"Response status code: {response.status_code}")
                print(f"Response headers: {response.headers}")
                
                # Try to decode the response content
                try:
                    # Parse the JSON response
                    data = response.json()
                    # The API returns a dictionary with 'results' key containing the pulses
                    pulses = data.get('results', [])
                    
                    print(f"Number of pulses received: {len(pulses)}")
                    
                except ValueError as e:
                    print(f"Failed to decode JSON. Response content: {response.text[:200]}...")
                    raise
                
                if not pulses:
                    print("No pulses received from the API")
                    return pd.DataFrame()
                
                # Structure to hold processed threats
                processed_threats = []
                
                # Debug information
                print(f"Processing {len(pulses)} pulses...")
                
                for pulse in pulses:
                    # Debug information
                    print(f"Processing pulse: {pulse.get('name', 'Unknown')}")
                    
                    indicators = pulse.get('indicators', [])
                    print(f"Found {len(indicators)} indicators in pulse")
                    
                    for indicator in indicators:
                        if indicator['type'] in ['IPv4', 'IPv6', 'domain', 'hostname', 'URL', 'CIDR']:
                            # Generate synthetic network traffic data for each threat
                            threat_data = generate_synthetic_traffic(
                                indicator['indicator'],
                                indicator['type'],
                                pulse.get('name', ''),
                                indicator.get('threat_score', 0)
                            )
                            if threat_data:
                                processed_threats.extend(threat_data)
                
                # Convert to DataFrame
                if processed_threats:
                    df = pd.DataFrame(processed_threats)
                    
                    # Save to CSV
                    output_file = "new_threats.csv"
                    df.to_csv(output_file, index=False)
                    print(f"Successfully saved {len(df)} synthetic traffic records to {output_file}")
                    return df
                
                print("No threats processed")
                return pd.DataFrame()
            
            except requests.exceptions.HTTPError as e:
                print(f"HTTP Error (attempt {attempt + 1}/{max_retries}): {str(e)}")
                if attempt < max_retries - 1:
                    time.sleep(retry_delay)
                else:
                    print("Max retries exceeded. Aborting.")
                    return pd.DataFrame()
            
            except (ConnectionError, Timeout) as e:
                print(f"Connection Error (attempt {attempt + 1}/{max_retries}): {str(e)}")
                if attempt < max_retries - 1:
                    time.sleep(retry_delay)
                else:
                    print("Max retries exceeded. Aborting.")
                    return pd.DataFrame()
            
            except Exception as e:
                print(f"Unexpected error fetching threats: {str(e)}")
                print(f"Error type: {type(e)}")
                # Print the actual response content for debugging
                print(f"Response content: {response.text[:500]}...")
                return pd.DataFrame()
    
    except Exception as e:
        print(f"Error initializing OTX: {str(e)}")
        return pd.DataFrame()


def generate_synthetic_traffic(indicator, indicator_type, threat_name, threat_score):
    """Generate synthetic network traffic data for detected threats."""
    synthetic_records = []
    num_records = max(1, min(int(threat_score * 2), 5))  # Generate 1-5 records based on threat score
    
    # Define attack categories based on indicator type and characteristics
    attack_categories = {
        'IPv4': ['Reconnaissance', 'DoS', 'Botnet', 'Malware', 'Exploits', 'C2', 'Ransomware', 'APT', 'Data Exfiltration', 'Cryptojacking', 'Zero-Day Exploits', 'New CVEs', 'Generic'],
        'IPv6': ['Reconnaissance', 'DoS', 'Botnet', 'Malware', 'Exploits', 'C2', 'Ransomware', 'APT', 'Data Exfiltration', 'Cryptojacking', 'Zero-Day Exploits', 'New CVEs', 'Generic'],
        'domain': ['Phishing', 'Malware', 'C2', 'Exploits', 'Spam', 'Fraud', 'Ransomware', 'APT', 'Credential Theft', 'Social Engineering', 'Zero-Day Exploits', 'New CVEs', 'Generic'],
        'hostname': ['Phishing', 'Malware', 'C2', 'Exploits', 'Spam', 'Fraud', 'Ransomware', 'APT', 'Credential Theft', 'Social Engineering', 'Zero-Day Exploits', 'New CVEs', 'Generic'],
        'URL': ['Phishing', 'Malware', 'Exploits', 'Drive-by Downloads', 'C2', 'Fraud', 'Ransomware', 'APT', 'Credential Theft', 'Social Engineering', 'Zero-Day Exploits', 'New CVEs', 'Generic'],
        'CIDR': ['Reconnaissance', 'DoS', 'Botnet', 'Malware', 'Exploits', 'C2', 'Ransomware', 'APT', 'Data Exfiltration', 'Cryptojacking', 'Zero-Day Exploits', 'New CVEs', 'Generic']
    }
    
    # Get possible attack categories for this indicator type
    possible_attacks = attack_categories.get(indicator_type, ['Generic'])
    
    # If the threat name suggests a new attack type, categorize it as 'New Attack Type'
    if "new" in threat_name.lower() or "unknown" in threat_name.lower():
        possible_attacks = ['New Attack Type']
    
    for _ in range(num_records):
        # Select attack category based on threat characteristics
        attack_cat = np.random.choice(possible_attacks)
        
        # Adjust network traffic patterns based on attack category
        if attack_cat == 'DoS':
            sbytes = np.random.randint(1000000, 10000000)  # Large byte counts
            dbytes = np.random.randint(1000, 5000)
            dur = np.random.uniform(0.1, 1.0)  # Short duration
        elif attack_cat == 'Reconnaissance':
            sbytes = np.random.randint(100, 1000)  # Small byte counts
            dbytes = np.random.randint(100, 1000)
            dur = np.random.uniform(0.01, 0.1)  # Very short duration
        elif attack_cat == 'New Attack Type':
            sbytes = np.random.randint(10000, 100000)  # Moderate byte counts
            dbytes = np.random.randint(10000, 100000)
            dur = np.random.uniform(1.0, 5.0)  # Moderate duration
        else:  # Generic or other categories
            sbytes = np.random.randint(100, 10000)
            dbytes = np.random.randint(100, 10000)
            dur = np.random.uniform(0, 10)
        
        record = {
            'sport': np.random.randint(1024, 65535),
            'dsport': np.random.randint(1024, 65535),
            'state': np.random.choice(['FIN', 'CON', 'INT', 'RST', 'CLO']),
            'dur': dur,
            'sbytes': sbytes,
            'dbytes': dbytes,
            'sttl': np.random.randint(32, 255),
            'dttl': np.random.randint(32, 255),
            'sloss': np.random.randint(0, 10),
            'dloss': np.random.randint(0, 10),
            'Sload': np.random.uniform(0, 100),
            'Dload': np.random.uniform(0, 100),
            'Spkts': np.random.randint(1, 100),
            'Dpkts': np.random.randint(1, 100),
            'swin': np.random.randint(1000, 65535),
            'dwin': np.random.randint(1000, 65535),
            'stcpb': np.random.randint(1000, 100000),
            'dtcpb': np.random.randint(1000, 100000),
            'smeansz': np.random.randint(10, 1000),
            'dmeansz': np.random.randint(10, 1000),
            'trans_depth': np.random.randint(0, 5),
            'res_bdy_len': np.random.randint(0, 1000),
            'Sjit': np.random.uniform(0, 1),
            'Djit': np.random.uniform(0, 1),
            'Stime': np.random.randint(1000000, 9999999),
            'Ltime': np.random.randint(1000000, 9999999),
            'Sintpkt': np.random.uniform(0, 1),
            'Dintpkt': np.random.uniform(0, 1),
            'tcprtt': np.random.uniform(0, 1),
            'synack': np.random.uniform(0, 1),
            'ackdat': np.random.uniform(0, 1),
            'label': 'ATTACK',  # Mark as attack
            'attack_cat': attack_cat  # Use the selected attack category
        }
        
        # Save the record to MongoDB
        threat_collection.insert_one(record)  # Save to MongoDB
        
        synthetic_records.append(record)
    
    return synthetic_records

def update_model_with_new_threats(new_threats_df, model_path):
    """Update the existing model with new threat data."""
    try:
        # Load existing model and preprocessor
        model = joblib.load(model_path)
        preprocessor = joblib.load("/media/fady/MiNa/fnct/graduation/network/OneDrive_2_9-26-2024/CSV Files/new_dataset/preprocessor.pkl")
        
        # Preprocess new threats
        X_new = preprocessor.transform(new_threats_df[MODEL_FEATURES])
        
        if "random_forest" in model_path:
            # For Random Forest, we need both features and labels for training
            y_new = new_threats_df['attack_cat']
            
            try:
                # Load existing training data
                #fix this part x,y 
                X_existing = joblib.load("/media/fady/MiNa/fnct/graduation/network/OneDrive_2_9-26-2024/CSV Files/new_dataset/rf_training_data.pkl")
                y_existing = joblib.load("/media/fady/MiNa/fnct/graduation/network/OneDrive_2_9-26-2024/CSV Files/new_dataset/rf_training_labels.pkl")
            except:
                # If no existing data, use the current model's data
                print("No existing training data found, using current model data")
                X_existing = model.estimators_[0].tree_.value
                y_existing = model.classes_[np.argmax(X_existing, axis=2).ravel()]
            
            # Combine existing and new data
            if isinstance(X_new, np.ndarray):
                X_combined = np.vstack([X_existing, X_new])
            else:
                X_combined = np.vstack([X_existing, X_new.toarray()])
            y_combined = np.concatenate([y_existing, y_new])
            
            # Create and train new Random Forest model
            new_model = RandomForestClassifier(
                n_estimators=200,
                random_state=42,
                class_weight='balanced',
                n_jobs=-1
            )
            new_model.fit(X_combined, y_combined)
            
            # Save training data for future updates
            joblib.dump(X_combined, "/media/fady/MiNa/fnct/graduation/network/OneDrive_2_9-26-2024/CSV Files/new_dataset/rf_training_data.pkl")
            joblib.dump(y_combined, "/media/fady/MiNa/fnct/graduation/network/OneDrive_2_9-26-2024/CSV Files/new_dataset/rf_training_labels.pkl")
            
            # Print performance metrics
            y_pred = new_model.predict(X_new)
            print("\nRandom Forest Performance on New Threats:")
            print(classification_report(y_new, y_pred))
            
        else:  # Isolation Forest
            try:
                # Load existing training data
                X_existing = joblib.load("/media/fady/MiNa/fnct/graduation/network/OneDrive_2_9-26-2024/CSV Files/new_dataset/if_training_data.pkl")
                print("Loaded existing Isolation Forest training data")
            except:
                print("No existing Isolation Forest training data found, using only new data")
                X_existing = None
            
            # Combine existing and new data
            if X_existing is not None:
                if isinstance(X_new, np.ndarray):
                    X_combined = np.vstack([X_existing, X_new])
                else:
                    X_combined = np.vstack([X_existing, X_new.toarray()])
            else:
                X_combined = X_new.toarray() if not isinstance(X_new, np.ndarray) else X_new
            
            # Create and train new Isolation Forest model
            new_model = IsolationForest(
                contamination=0.1,
                n_estimators=200,
                random_state=42,
                n_jobs=-1
            )
            new_model.fit(X_combined)
            
            # Save training data for future updates
            joblib.dump(X_combined, "/media/fady/MiNa/fnct/graduation/network/OneDrive_2_9-26-2024/CSV Files/new_dataset/if_training_data.pkl")
            
            # Print performance metrics
            anomaly_scores = -new_model.score_samples(X_new)
            predictions = new_model.predict(X_new)
            print("\nIsolation Forest Performance on New Threats:")
            print(f"Number of anomalies detected: {sum(predictions == -1)}")
            print(f"Number of normal instances: {sum(predictions == 1)}")
            print(f"Average anomaly score: {np.mean(anomaly_scores):.3f}")
            print(f"Anomaly score threshold: {np.percentile(anomaly_scores, 90):.3f}")
        
        # Save updated model
        model_save_path = model_path.replace(".pkl", "_updated.pkl")
        joblib.dump(new_model, model_save_path)
        print(f"Model updated and saved as {model_save_path}")
        
        return new_model
        
    except Exception as e:
        print(f"Error updating model: {str(e)}")
        raise

if __name__ == "__main__":
    # Fetch new threats and generate synthetic data
    print("Fetching network threats and generating synthetic data...")
    threats_df = fetch_network_threats()
    
    if not threats_df.empty:
        print("\nUpdating model with new threats...")
        update_model_with_new_threats(threats_df)
    else:
        print("No new threats found to update the model.")

#1-load data from mongodb  
#2-upadate update_model_with_new_threats to fit the updates we maked to the model
#3- add the model to the database
#4-try to make the data came from attack traffic from snort
