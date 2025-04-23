
import sys
import logging
import argparse
import json
import pandas as pd
import numpy as np
from main2 import handle_new_scenario
import gc

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout)
    ]
)

def process_data_file(data_file):
    """
    Process a data file through handle_new_scenario in chunks to save memory
    
    Args:
        data_file (str): Path to the data file to analyze
        
    Returns:
        dict: Analysis results in JSON format
    """
    try:
        logging.info(f"Processing data file: {data_file}")
        
        # Determine the file format
        is_csv = data_file.endswith('.csv')
        is_json = data_file.endswith('.json')
        
        if not (is_csv or is_json):
            raise ValueError(f"Unsupported file format: {data_file}")
        
        # Get the total number of rows to process
        if is_csv:
            # Count lines in CSV without loading the whole file
            with open(data_file, 'r') as f:
                total_rows = sum(1 for _ in f) - 1  # Subtract header
            logging.info(f"CSV file has {total_rows} rows")
            
            # Process in chunks
            CHUNK_SIZE = 5000  # Adjust based on memory constraints
            results = []
            total_processed = 0
            
            # Process the first chunk to get column names and handle feature mismatch
            first_chunk = pd.read_csv(data_file, nrows=1)
            column_names = list(first_chunk.columns)
            logging.info(f"Detected {len(column_names)} columns in CSV file")
            
            for chunk in pd.read_csv(data_file, chunksize=CHUNK_SIZE):
                chunk_size = len(chunk)
                total_processed += chunk_size
                logging.info(f"Processing chunk {total_processed}/{total_rows} ({int(total_processed/total_rows*100)}%)")
                
                try:
                    # Process the chunk
                    chunk_results = handle_new_scenario(chunk)
                    results.extend(chunk_results)
                except Exception as feature_error:
                    if "Feature shape mismatch" in str(feature_error):
                        logging.warning(f"Feature mismatch detected: {feature_error}")
                        
                        # Get expected feature count from error message
                        import re
                        match = re.search(r'expected: (\d+), got (\d+)', str(feature_error))
                        if match:
                            expected_features = int(match.group(1))
                            actual_features = int(match.group(2))
                            
                            # Add missing columns with zero values
                            if actual_features < expected_features:
                                missing_cols = expected_features - actual_features
                                logging.info(f"Adding {missing_cols} missing features with zero values")
                                
                                for i in range(missing_cols):
                                    col_name = f"missing_feature_{i+1}"
                                    chunk[col_name] = 0
                                
                                # Try again with padded features
                                chunk_results = handle_new_scenario(chunk)
                                results.extend(chunk_results)
                            else:
                                raise
                        else:
                            raise
                    else:
                        raise
                
                # Force garbage collection after each chunk
                chunk = None
                gc.collect()
        
        elif is_json:
            # For JSON files, read in chunks of records
            with open(data_file, 'r') as f:
                raw_data = json.load(f)
                
            # Handle both array format and object with records array
            if isinstance(raw_data, list):
                data_records = raw_data
            elif isinstance(raw_data, dict) and 'records' in raw_data:
                data_records = raw_data['records']
            else:
                raise ValueError("JSON format not supported. Must be an array of records or an object with a 'records' array.")
                
            total_rows = len(data_records)
            logging.info(f"JSON file has {total_rows} records")
            
            # Process in chunks
            CHUNK_SIZE = 5000  # Adjust based on memory constraints
            results = []
            
            for i in range(0, total_rows, CHUNK_SIZE):
                end_idx = min(i + CHUNK_SIZE, total_rows)
                chunk_records = data_records[i:end_idx]
                chunk = pd.DataFrame(chunk_records)
                
                logging.info(f"Processing records {i+1} to {end_idx} of {total_rows} ({int(end_idx/total_rows*100)}%)")
                
                try:
                    # Process the chunk
                    chunk_results = handle_new_scenario(chunk)
                    results.extend(chunk_results)
                except Exception as feature_error:
                    if "Feature shape mismatch" in str(feature_error):
                        logging.warning(f"Feature mismatch detected: {feature_error}")
                        
                        # Get expected feature count from error message
                        import re
                        match = re.search(r'expected: (\d+), got (\d+)', str(feature_error))
                        if match:
                            expected_features = int(match.group(1))
                            actual_features = int(match.group(2))
                            
                            # Add missing columns with zero values
                            if actual_features < expected_features:
                                missing_cols = expected_features - actual_features
                                logging.info(f"Adding {missing_cols} missing features with zero values")
                                
                                for i in range(missing_cols):
                                    col_name = f"missing_feature_{i+1}"
                                    chunk[col_name] = 0
                                
                                # Try again with padded features
                                chunk_results = handle_new_scenario(chunk)
                                results.extend(chunk_results)
                            else:
                                raise
                        else:
                            raise
                    else:
                        raise
                
                # Force garbage collection after each chunk
                chunk = None
                chunk_records = None
                gc.collect()
        
        # Count anomalies
        anomaly_count = sum(1 for r in results if r.get('anomaly_status') == 'Anomalous' or r.get('prediction') == 1 or r.get('anomaly') is True)
        
        # Build result object
        result_obj = {
            "status": "success",
            "results": results,
            "summary": {
                "filename": data_file.split('/')[-1],
                "totalRecords": len(results),
                "totalAnomalies": anomaly_count,
                "processedFeatures": len(column_names) if 'column_names' in locals() else 'unknown'
            }
        }
        
        # Convert to JSON
        return result_obj
    except Exception as e:
        logging.error(f"Error processing file: {str(e)}", exc_info=True)
        return {
            "status": "error",
            "error": str(e),
            "summary": {
                "filename": data_file.split('/')[-1] if data_file else "unknown",
                "processed": False
            }
        }

def run_all():
    # Parse command line arguments
    parser = argparse.ArgumentParser(description='Process network traffic data files')
    parser.add_argument('--data', type=str, help='Path to data file for analysis')
    
    args = parser.parse_args()
    
    if args.data:
        # Process data file
        result = process_data_file(args.data)
        
        # Output JSON to stdout
        print(json.dumps(result))
    else:
        parser.print_help()

if __name__ == "__main__":
    run_all()
