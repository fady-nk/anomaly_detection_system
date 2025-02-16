import os
import pandas as pd
import chardet

# Define the paths
folder_path = '/media/fady/MiNa/fnct/graduation/network/OneDrive_2_9-26-2024/CSV Files'
output_folder = '/media/fady/MiNa/fnct/graduation/network/OneDrive_2_9-26-2024/CSV Files/new_dataset'

# Create output folder if it doesn't exist
if not os.path.exists(output_folder):
    os.makedirs(output_folder)

# Column names for the main UNSW-NB15 dataset
main_column_names = ['srcip', 'sport', 'dstip', 'dsport', 'proto', 'state', 'dur', 'sbytes', 
                'dbytes', 'sttl', 'dttl', 'sloss', 'dloss', 'service', 'Sload', 'Dload', 'Spkts', 
                'Dpkts', 'swin', 'dwin', 'stcpb', 'dtcpb', 'smeansz', 'dmeansz', 
                'trans_depth', 'res_bdy_len', 'Sjit', 'Djit', 'Stime', 'Ltime', 
                'Sintpkt', 'Dintpkt', 'tcprtt', 'synack', 'ackdat', 'is_sm_ips_ports',
                'ct_state_ttl', 'ct_flw_http_mthd', 'is_ftp_login', 'ct_ftp_cmd', 
                'ct_srv_src', 'ct_srv_dst', 'ct_dst_ltm', 'ct_src_ltm', 'ct_src_dport_ltm', 
                'ct_dst_sport_ltm', 'ct_dst_src_ltm', 'attack_cat', 'label']

def detect_encoding(file_path):
    with open(file_path, 'rb') as file:
        raw_data = file.read()
    return chardet.detect(raw_data)['encoding']

def process_csv_files(folder_path, output_folder):
    for filename in os.listdir(folder_path):
        if filename.endswith(".csv"):
            file_path = os.path.join(folder_path, filename)
            
            try:
                # Detect the file encoding
                encoding = detect_encoding(file_path)
                
                # Load the dataset without headers and handle mixed data types
                df = pd.read_csv(file_path, encoding=encoding, low_memory=False)
                
                print(f"Processing {filename} with {df.shape[1]} columns.")
                
                # Handle different file types
                if filename in ["NUSW-NB15_features.csv", "NUSW-NB15_GT.csv"]:
                    # These files likely contain feature descriptions or ground truth, so we'll just save them as is
                    pass
                elif df.shape[1] == 49:
                    # For files with 49 columns, we'll use the main column names
                    df.columns = main_column_names
                elif df.shape[1] == 45:
                    # For files with 45 columns, we'll use the first 45 main column names
                    df.columns = main_column_names[:45]
                else:
                    print(f"Warning: Unexpected number of columns in {filename}. Skipping this file.")
                    continue
                
                # Save the processed file to the output folder
                output_file_path = os.path.join(output_folder, filename)
                df.to_csv(output_file_path, index=False, encoding='utf-8')
                
                print(f"Processed {filename} successfully.")
            except Exception as e:
                print(f"Error processing {filename}: {str(e)}")

process_csv_files(folder_path, output_folder)
