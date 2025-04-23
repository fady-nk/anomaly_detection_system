from main import handle_new_scenario
import sys
import logging
import argparse
import json
import pandas as pd

# Set up logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

def process_data_file(data_file):
    """Process a data file through handle_new_scenario and return results as JSON"""
    try:
        logging.info(f"Processing data file: {data_file}")
        
        # Read the data file
        if data_file.endswith('.csv'):
            data = pd.read_csv(data_file)
        elif data_file.endswith('.json'):
            data = pd.read_json(data_file)
        else:
            return json.dumps({
                "status": "error",
                "message": "Unsupported file format. Please provide a CSV or JSON file.",
                "data_file": data_file
            })
        
        # Run the data through handle_new_scenario
        results = handle_new_scenario(data)
        
        # Convert results to JSON
        if isinstance(results, pd.DataFrame):
            results_dict = results.to_dict(orient='records')
            
            # Add summary information
            summary = {
                "total_records": len(results),
                "anomalies_detected": sum(results["anomaly_status"] == "Anomalous"),
                "attack_types": results["attack_prediction"].value_counts().to_dict()
            }
            
            output = {
                "status": "success",
                "data_file": data_file,
                "summary": summary,
                "results": results_dict
            }
        else:
            output = {
                "status": "error",
                "message": "Failed to process data",
                "data_file": data_file
            }
        
        return json.dumps(output, default=str)
    
    except Exception as e:
        logging.error(f"Error processing data file: {e}")
        return json.dumps({
            "status": "error",
            "message": str(e),
            "data_file": data_file
        })

if __name__ == "__main__":
    # Parse command line arguments
    parser = argparse.ArgumentParser(description="Network Traffic Analysis")
    parser.add_argument('--data', required=True, help='Path to data file (CSV or JSON) to analyze')
    
    args = parser.parse_args()
    
    # Process data file and print results to stdout
    result = process_data_file(args.data)
    print(result)

