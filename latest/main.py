from sklearn.preprocessing import StandardScaler, OneHotEncoder
import numpy as np
import pandas as pd
import re
from sklearn.metrics import classification_report
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.model_selection import train_test_split, GridSearchCV
from sklearn.impute import SimpleImputer
from sklearn.feature_selection import  SelectFromModel
from sklearn.pipeline import Pipeline
from sklearn.compose import ColumnTransformer
import joblib
import logging
import os
from xgboost import XGBClassifier
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import f1_score
import traceback
from threatupdate import update_model_with_new_threats,fetch_network_threats

feature_mapping = {
    "source_ip": ["srcip", "src_address", "origin_ip", "s_ip", "source_ipv4", "src_host", "source_host"],
    "destination_ip": ["dstip", "dest_address", "target_ip", "d_ip", "destination_ipv4", "dst_host", "destination_host"],
    "source_port": ["sport", "src_port", "origin_port", "s_port", "source_port_number", "srcport"],
    "destination_port": ["dsport", "dest_port", "target_port", "d_port", "destination_port_number", "dstport"],
    "protocol": ["proto", "protocol", "service", "app_proto", "transport_protocol", "ip_protocol", "l4_protocol"],
    "duration": ["dur", "duration", "flow_duration", "time", "connection_duration", "session_duration"],
    "bytes_sent": ["sbytes", "src_bytes", "bytes_out", "tx_bytes", "sent_bytes", "out_bytes"],
    "bytes_received": ["dbytes", "dst_bytes", "bytes_in", "rx_bytes", "received_bytes", "in_bytes"],
    "packets_sent": ["spkts", "src_pkts", "tx_packets", "sent_packets", "out_packets"],
    "packets_received": ["dpkts", "dst_pkts", "rx_packets", "received_packets", "in_packets"],
    "source_ttl": ["sttl", "src_ttl", "source_time_to_live", "s_ttl"],
    "destination_ttl": ["dttl", "dst_ttl", "destination_time_to_live", "d_ttl"],
    "source_loss": ["sloss", "src_loss", "source_packet_loss", "s_loss"],
    "destination_loss": ["dloss", "dst_loss", "destination_packet_loss", "d_loss"],
    "source_load": ["Sload", "src_load", "source_traffic_load", "s_load"],
    "destination_load": ["Dload", "dst_load", "destination_traffic_load", "d_load"],
    "source_window_size": ["swin", "src_win", "source_window", "s_win"],
    "destination_window_size": ["dwin", "dst_win", "destination_window", "d_win"],
    "source_tcp_base": ["stcpb", "src_tcpb", "source_tcp_base_seq", "s_tcpb"],
    "destination_tcp_base": ["dtcpb", "dst_tcpb", "destination_tcp_base_seq", "d_tcpb"],
    "source_mean_packet_size": ["smeansz", "src_mean_pkt_size", "source_avg_pkt_size", "s_meansz"],
    "destination_mean_packet_size": ["dmeansz", "dst_mean_pkt_size", "destination_avg_pkt_size", "d_meansz"],
    "transaction_depth": ["trans_depth", "transaction_depth", "http_transaction_depth", "trans_depth_count"],
    "response_body_length": ["res_bdy_len", "response_body_length", "http_response_length", "res_body_len"],
    "source_jitter": ["Sjit", "src_jitter", "source_packet_jitter", "s_jit"],
    "destination_jitter": ["Djit", "dst_jitter", "destination_packet_jitter", "d_jit"],
    "start_time": ["Stime", "start_time", "flow_start_time", "session_start_time"],
    "last_time": ["Ltime", "last_time", "flow_end_time", "session_end_time"],
    "source_inter_packet_time": ["Sintpkt", "src_inter_pkt_time", "source_pkt_interval", "s_intpkt"],
    "destination_inter_packet_time": ["Dintpkt", "dst_inter_pkt_time", "destination_pkt_interval", "d_intpkt"],
    "tcp_rtt": ["tcprtt", "tcp_round_trip_time", "rtt", "tcp_rtt_time"],
    "syn_ack_time": ["synack", "syn_ack_time", "tcp_syn_ack_time", "syn_ack_delay"],
    "ack_data_time": ["ackdat", "ack_data_time", "tcp_ack_data_time", "ack_data_delay"],
    "bytes_ratio": ["sbytes/dbytes", "src_bytes/dst_bytes", "tx_bytes/rx_bytes", "sent_bytes/received_bytes"],
    "packet_ratio": ["Spkts/Dpkts", "src_pkts/dst_pkts", "tx_packets/rx_packets", "sent_packets/received_packets"]
}

def map_features(df):
    """Map features dynamically using regex for flexible matching"""
    # Normalize column names
    df.columns = df.columns.str.strip().str.lower()
    
    mapped_columns = set()
    for standard_name, alternatives in feature_mapping.items():
       pattern = re.compile(f"({'|'.join(alternatives)})", re.IGNORECASE)
       matched_cols = [col for col in df.columns if pattern.search(col) and col not in mapped_columns]
       
       if matched_cols:
           # Keep original column and create mapped column
           df[standard_name] = df[matched_cols[0]]  # Save the mapped feature
           mapped_columns.add(matched_cols[0])  # Track the original column to avoid duplicates
           print(f"Mapped feature: {standard_name} from {matched_cols[0]}")
       else:
           print(f"No match found for feature: {standard_name}")
    df.drop(columns=mapped_columns, inplace=True)

    return df

def create_engineered_features(df):
    """Generate network-specific derived features"""
    # Traffic ratios
    if 'bytes_sent' in df.columns and 'bytes_received' in df.columns:
        df['bytes_ratio'] = df['bytes_sent'] / (df['bytes_received'] + 1e-6)  # Prevent division by zero

    # Packet timing features
    if 'Stime' in df.columns and 'Ltime' in df.columns:
        df['session_duration'] = df['Ltime'] - df['Stime']

    # Protocol-specific features
    if 'protocol' in df.columns:
        df['is_http'] = df['protocol'].str.contains('80|http', case=False).astype(int)

    return df
def data_cleaning(df):
    """
    Clean the input DataFrame by mapping features, creating engineered features,
    handling missing values, and ensuring proper data types.
    """
    try:
        logging.info("Starting data cleaning process")
        
        # Convert to DataFrame if it's a list or dict
        if isinstance(df, list):
            df = pd.DataFrame(df)
            logging.info(f"Converted list with {len(df)} items to DataFrame")
        elif isinstance(df, dict):
            df = pd.DataFrame([df])
            logging.info("Converted dictionary to DataFrame")
            
        # Check if df is empty
        if df.empty:
            logging.error("Empty DataFrame provided to data_cleaning")
            return pd.DataFrame()  # Return empty DataFrame
            
        # Normalize column names (strip whitespace and lowercase)
        df.columns = df.columns.str.strip().str.lower()
        # Step 2: Map features to standard names using feature_mapping
        df = map_features(df)
        print(df.columns)  # Check the DataFrame after mapping
        # Step 1: Ensure required columns exist
        required_columns = ['source_ip', 'destination_ip','source_port','destination_port']
        for col in required_columns:
            if col not in df.columns:
                df[col] = 'Unknown'  # Add with default value if not present

        

        # Step 3: Create engineered features
        df = create_engineered_features(df)

        # Step 4: Ensure ALL engineered features exist (e.g., 'bytes_ratio')
        engineered_features = ['bytes_ratio', 'session_duration', 'is_http']
        for feat in engineered_features:
            if feat not in df.columns:
                df[feat] = np.nan  # Add with NaN if not created

        # Ensure all mapped features exist
        for standard_name in feature_mapping.keys():
            if standard_name not in df.columns:
                df[standard_name] = np.nan  # Explicitly add missing mapped features

        #print("we in cleaning", df.head())

        # Step 5: Remove duplicate columns to avoid KeyErrors
        # Exclude IP columns from the duplicate check
        non_ip_columns = [col for col in df.columns if col not in required_columns]
        df = df.loc[:, ~df.columns.duplicated()].copy()

        # Step 6: Handle missing values and ensure proper data types
        df = df.replace(['missing', 'Unknown', 'N/A', 'NaN', 'null'], np.nan)

        # Identify numeric and categorical columns
        numeric_cols = df.select_dtypes(include=['int64', 'float64']).columns
        categorical_cols = df.select_dtypes(exclude=['int64', 'float64']).columns

        # Ensure numeric columns are properly typed
        for col in numeric_cols:
            if col in df.columns:  # Check if the column exists
                df[col] = pd.to_numeric(df[col], errors='coerce')  # Convert to numeric, coerce errors to NaN
            else:
                logging.warning(f"Numeric column '{col}' not found in DataFrame. Skipping.")

        # Ensure categorical columns are properly typed
        for col in categorical_cols:
            if col in df.columns:  # Check if the column exists
                df[col] = df[col].astype('category')  # Convert to categorical type
                # Add 'Unknown' category if it doesn't exist
                if 'Unknown' not in df[col].cat.categories:
                    df[col] = df[col].cat.add_categories(['Unknown'])
            else:
                logging.warning(f"Categorical column '{col}' not found in DataFrame. Skipping.")

        # Handle missing values in numeric columns
        for col in numeric_cols:
            if col in df.columns and df[col].isnull().any():
                # Check if the column has at least one non-NaN value
                if df[col].notna().any():
                    median_val = df[col].median()
                    df[col] = df[col].fillna(median_val)
                else:
                    # If all values are NaN, fill with 0 or another default value
                    df[col] = df[col].fillna(0)

        # Handle missing values in categorical columns
        for col in categorical_cols:
            if col in df.columns and df[col].isnull().any():
                df[col] = df[col].fillna('Unknown')

        # Handle missing values in IP columns
        for col in required_columns:
            if col in df.columns and df[col].isnull().any():
                df[col] = df[col].fillna('Unknown')

        # Remove rows with all NaN values (excluding IP columns)
        non_ip_columns = [col for col in df.columns if col not in required_columns]
        df = df.dropna(subset=non_ip_columns, how='all')

        # Step 7: Handle missing timestamp
        if 'timestamp' in df.columns:
            df['timestamp'] = pd.to_datetime(df['timestamp']).fillna(pd.Timestamp.now())
        else:
            df['timestamp'] = pd.Timestamp.now()

        # Step 8: Include all features in the final DataFrame
        final_df = df.copy()

        logging.info("Data cleaning process completed successfully")
        return final_df

    except Exception as e:
        logging.error(f"Error in data_cleaning: {str(e)}", exc_info=True)
        raise


def train_on_multiple_csvs(folder_path, label_column='label', attack_column='attack_cat'):
    try:
        # Initialize an empty list to hold data from all CSV files
        all_data = []

        # Iterate through each CSV file in the specified folder
        for filename in os.listdir(folder_path):
            if filename.endswith(".csv"):
                file_path = os.path.join(folder_path, filename)
                data = pd.read_csv(file_path)
                all_data.append(data)
                logging.info(f"Loaded {filename} with {len(data)} rows.")

        # Combine all data into a single DataFrame
        combined_data = pd.concat(all_data, ignore_index=True)
        logging.info(f"Total data size after combining all CSVs: {len(combined_data)} rows.")

        # Proceed with training on the combined data
        return data_train(combined_data, label_column, attack_column)

    except Exception as e:
        logging.error(f"Error in train_on_multiple_csvs: {str(e)}")
        raise



def save_or_update_model(file_path, model, X_new=None, y_new=None):
            # Check if the file already exists
            if os.path.exists(file_path):
                try:
                    # Load the existing model
                    old_model = joblib.load(file_path)
                    
                    # Check if the model supports partial_fit for incremental updates
                    if hasattr(old_model, 'partial_fit') and X_new is not None and y_new is not None:
                        # Update the model with new data
                        old_model.partial_fit(X_new, y_new)
                        joblib.dump(old_model, file_path)  # Save the updated model
                    else:
                        # If the model doesn't support incremental learning, replace it entirely
                        joblib.dump(model, file_path)  # Overwrite with the new model
                except Exception as e:
                    logging.error(f"Error updating model {file_path}: {str(e)}")
                    # If there's an error, save the new model
                    joblib.dump(model, file_path)
            else:
                # If the file does not exist, save the new model
                joblib.dump(model, file_path)



def data_train(df, label_column='label', attack_column='attack_cat'):
    try:
        if df is None or df.empty:
            logging.error("The input DataFrame is empty or None. Cannot proceed with training.")
            return None, None, None, None

        # Data cleaning and preprocessing
        df = data_cleaning(df)
        if df is None:
            logging.error("Data cleaning returned None. Cannot proceed with training.")
            return None, None, None, None

        logging.info(f"Available columns after data cleaning: {df.columns.tolist()}")

        # Validate required columns
        if label_column not in df.columns:
            logging.error(f"Required column '{label_column}' not found.")
            return None, None, None, None

        # Handle string labels - convert to numeric if needed
        if df[label_column].dtype == 'object':
            # If label is string, convert to numeric (0 for normal, 1 for attack)
            df[label_column] = df[label_column].apply(lambda x: 0 if str(x).lower() in ['normal', 'benign', '0'] else 1)

        # Handle missing attack_column
        if attack_column not in df.columns:
            logging.warning(f"Attack category column '{attack_column}' not found. Creating empty column.")
            df[attack_column] = None

        # Ensure 'Normal' and 'Unknown' are valid categories
        if isinstance(df[attack_column].dtype, pd.CategoricalDtype):
            current_categories = df[attack_column].cat.categories
            if 'Normal' not in current_categories:
                df[attack_column] = df[attack_column].cat.add_categories(['Normal'])
            if 'Unknown' not in current_categories:
                df[attack_column] = df[attack_column].cat.add_categories(['Unknown'])

        # Process attack categories:
        # 1. If label is 0, set attack_cat to 'Normal'
        # 2. If label is 1 and attack_cat is empty/NaN, set to 'Unknown'
        # 3. Otherwise, keep the original attack_cat
        df[attack_column] = df.apply(
            lambda row: 'Normal' if row[label_column] == 0
            else ('Unknown' if pd.isna(row[attack_column]) or str(row[attack_column]).strip() == '' else row[attack_column]),
            axis=1
        )

        # Proceed with splitting features and labels
        feature_columns = [col for col in df.columns if col not in [label_column, attack_column]]
        numeric_features = df[feature_columns].select_dtypes(include=['number']).columns.tolist()
        categorical_features = df[feature_columns].select_dtypes(exclude=['number']).columns.tolist()

        # Convert categorical columns to string
        for col in categorical_features:
            df[col] = df[col].astype(str)

        # ======================
        # 2. Data Splitting
        # ======================
        X = df.drop([label_column, attack_column], axis=1)
        y_label = df[label_column]
        y_attack = df[attack_column]
        
        # Use train_test_split with all three components
        X_train, X_test, y_train_label, y_test_label, y_train_attack, y_test_attack = train_test_split(
            X, y_label, y_attack,
            test_size=0.3, 
            stratify=y_label,
            random_state=42
        )

        # Ensure no NaN values in attack labels
        y_train_attack = y_train_attack.fillna('Unknown')
        y_test_attack = y_test_attack.fillna('Unknown')

        # Preprocessing pipelines for numeric and categorical features
        numeric_transformer = Pipeline([
            ('imputer', SimpleImputer(strategy='mean')),
            ('scaler', StandardScaler())
        ])

        categorical_transformer = Pipeline([
            ('imputer', SimpleImputer(strategy='constant', fill_value='Unknown')),
            ('onehot', OneHotEncoder(handle_unknown='ignore'))
        ])

        # Preprocessing pipeline
        preprocessor = ColumnTransformer(
            transformers=[
                ('num', numeric_transformer, numeric_features),
                ('cat', categorical_transformer, categorical_features)
            ]
        )

        # Preprocess data
        X_train_preprocessed = preprocessor.fit_transform(X_train)
        X_test_preprocessed = preprocessor.transform(X_test)
        #joblib.dump(preprocessor, '/media/fady/MiNa/fnct/graduation/network/main/new_models_2025/sample/preprocessor25.pkl')

        # Feature selection
        selector = SelectFromModel(RandomForestClassifier(random_state=42), threshold="mean")
        
        # Encode attack categories for training
        le_attack = LabelEncoder()
        y_train_attacks_encoded = le_attack.fit_transform(y_train_attack)
        y_test_attacks_encoded = le_attack.transform(y_test_attack)
        
        # Apply feature selection
        X_train_selected = selector.fit_transform(X_train_preprocessed, y_train_attacks_encoded)
        X_test_selected = selector.transform(X_test_preprocessed)
        #joblib.dump(selector, '/media/fady/MiNa/fnct/graduation/network/main/new_models_2025/sample/feature_selector25.pkl')
        #joblib.dump(le_attack, '/media/fady/MiNa/fnct/graduation/network/main/new_models_2025/sample/label_encoder25.pkl')

        # ------------------- Isolation Forest Hyperparameter Tuning & Threshold Optimization -------------------


        param_grid = {
            'n_estimators': [200, 300,500],
            'max_samples': ['auto', 0.7, 0.8, 0.9],
            'contamination': [0.05, 0.1, 0.15],
            'bootstrap': [True, False]
        }

        best_f1 = -1
        best_IF = None
        best_threshold = None
        # Loop over parameter combinations
        for n in param_grid['n_estimators']:
            for ms in param_grid['max_samples']:
                for cont in param_grid['contamination']:
                    for boot in param_grid['bootstrap']:
                        IF_candidate = IsolationForest(
                            n_estimators=n,
                            max_samples=ms,
                            contamination=cont,
                            bootstrap=boot,
                            random_state=42,
                            n_jobs=-1,
                            verbose=0
                        )
                        IF_candidate.fit(X_train_preprocessed)
                        dec_train = IF_candidate.decision_function(X_train_preprocessed)
                        thresholds = np.linspace(np.min(dec_train), np.max(dec_train), 100)
                        for t in thresholds:
                            preds = (dec_train < t).astype(int)  # 1 indicates anomaly (attack)
                            current_f1 = f1_score(y_train_label, preds, pos_label=1)
                            if current_f1 > best_f1:
                                best_f1 = current_f1
                                best_IF = IF_candidate
                                best_threshold = t

        # Use the best Isolation Forest and optimized threshold
        y_pred_train_binary = (best_IF.decision_function(X_train_preprocessed) < best_threshold).astype(int)
        y_pred_test_binary = (best_IF.decision_function(X_test_preprocessed) < best_threshold).astype(int)

        print("\nIsolation Forest - Training Set Classification Report (Optimized):")
        print(classification_report(y_train_label, y_pred_train_binary, target_names=['BENIGN', 'ATTACK']))
        print("\nIsolation Forest - Test Set Classification Report (Optimized):")
        print(classification_report(y_test_label, y_pred_test_binary, target_names=['BENIGN', 'ATTACK']))

        #joblib.dump(best_IF, '/media/fady/MiNa/fnct/graduation/network/main/new_models_2025/sample/isolation_forest25.pkl')

      # ------------------- XGBoost (Attack Type Classification) -------------------
        try:
            # XGBoost for attack type classification
            print("\nTraining XGBoost model for attack type classification...")
            
            
                       
            # Hyperparameter tuning for XGBoost
            param_grid = {
                'max_depth': [3, 5, 7],
                'learning_rate': [0.05, 0.1, 0.2],
                'n_estimators': [ 100, 200,300],
                'gamma': [0, 0.1, 0.2]
            }
            
            grid_search = GridSearchCV(
                estimator=XGBClassifier(objective='multi:softprob', num_class=len(le_attack.classes_), random_state=42), # ,tree_method="gpu_hist",
                #predictor="gpu_predictor",
                #gpu_id=0),
                
                param_grid=param_grid,
                cv=5,
                scoring='f1_weighted',
                n_jobs=-1
            )
            
            grid_search.fit(X_train_selected, y_train_attacks_encoded)
            
            # Get the best model
            best_model = grid_search.best_estimator_
            
            # Evaluate the best model
            y_pred_best = best_model.predict(X_test_selected)
            y_pred_best_decoded = le_attack.inverse_transform(y_pred_best)
            
            print("\nBest XGBoost Model - Attack Type Classification Report:")
            print(f"Best Parameters: {grid_search.best_params_}")
            print(classification_report(y_test_attack, y_pred_best_decoded, zero_division=0))
            
            # Save the best model
            #joblib.dump(best_model, '/media/fady/MiNa/fnct/graduation/network/main/new_models_2025/sample/xgboost_best_attack_classifier25.pkl')
                        # Feature importance for the best model
            feature_importance = best_model.feature_importances_
            print("\nFeature Importance:")
            for i, importance in enumerate(feature_importance):
                print(f"Feature {i}: {importance}")
                
        except Exception as e:
            logging.error(f"XGBoost training failed: {e}")
            best_model = None
            
        return best_model, preprocessor, selector, le_attack

    except Exception as e:
        logging.error(f"Training failed: {e}")
        return None, None, None, None




def handle_new_scenario(new_data, contamination=0.05):
    try:
        logging.info("Starting handle_new_scenario")
        
        # Load models with absolute paths
        isolation_forest = joblib.load("/media/fady/MiNa/fnct/graduation/network/main/new_models_2025/sample/isolation_forest25.pkl")
        preprocessor = joblib.load("/media/fady/MiNa/fnct/graduation/network/main/new_models_2025/sample/preprocessor25.pkl")
        xgb_classifier = joblib.load("/media/fady/MiNa/fnct/graduation/network/main/new_models_2025/sample/xgboost_best_attack_classifier25.pkl")
        selector = joblib.load("/media/fady/MiNa/fnct/graduation/network/main/new_models_2025/sample/feature_selector25.pkl")
        label_encoder = joblib.load("/media/fady/MiNa/fnct/graduation/network/main/new_models_2025/sample/label_encoder25.pkl")

        
        # 1. CRITICAL FIX: Make a deep copy of the network data BEFORE any processing
        # This ensures we preserve the original IPs regardless of what happens late
        
        # Store the original data length for later use
        original_data_length = len(new_data)
        print(f"Original data length: {original_data_length}")
        
        # 2. Get EXACT features expected by preprocessor
        required_features = preprocessor.feature_names_in_
        logging.info(f"Preprocessor requires {len(required_features)} features")

        # 3. Initial cleaning with feature preservation
        cleaned_data = data_cleaning(new_data.copy())
        

        # 4a. Add missing required features
        for feat in required_features:
            if feat not in cleaned_data.columns:
                # Determine feature type from preprocessor configuration
                if feat in preprocessor.named_transformers_['num'].feature_names_in_:
                    cleaned_data[feat] = np.nan  # Numeric placeholder
                    logging.info(f"Added numeric feature: {feat}")
                else:
                    cleaned_data[feat] = 'missing'  # Categorical placeholder
                    logging.info(f"Added categorical feature: {feat}")

        # 4b. Type enforcement
        # Convert numeric features
        numeric_features = preprocessor.named_transformers_['num'].feature_names_in_
        for feat in numeric_features:
            # Clean non-numeric values
            cleaned_data[feat] = pd.to_numeric(cleaned_data[feat], errors='coerce')
            # Impute missing values with median
            if not cleaned_data[feat].isnull().all():
                median_val = cleaned_data[feat].median()
                cleaned_data[feat] = cleaned_data[feat].fillna(median_val)
            else:
                cleaned_data[feat] = cleaned_data[feat].fillna(0)

        # Convert categorical features
        categorical_features = preprocessor.named_transformers_['cat'].feature_names_in_
        for feat in categorical_features:
            cleaned_data[feat] = cleaned_data[feat].astype('category')
            if 'missing' not in cleaned_data[feat].cat.categories:
                cleaned_data[feat] = cleaned_data[feat].cat.add_categories(['missing'])
            cleaned_data[feat] = cleaned_data[feat].fillna('missing')

        # 5. Column ordering and validation
        processed_data = cleaned_data[required_features].copy()
        
        # 6. Final type check before preprocessing
        for feat in numeric_features:
            if not pd.api.types.is_numeric_dtype(processed_data[feat]):
                raise ValueError(f"Non-numeric values in {feat} after cleaning")

        # 7. Preprocessing with fallback
        used_fallback = False
        try:
            preprocessed_data = preprocessor.transform(processed_data)
        except ValueError as e:
            logging.error(f"Preprocessing failed: {str(e)}")
            # Fallback: Create empty DataFrame with exact features
            fallback_data = pd.DataFrame(columns=required_features)
            for feat in required_features:
                if feat in numeric_features:
                    fallback_data[feat] = [0.0] * original_data_length  # Maintain original length
                else:
                    fallback_data[feat] = ['missing'] * original_data_length  # Maintain original length
            preprocessed_data = preprocessor.transform(fallback_data)
            used_fallback = True
            logging.warning("Used fallback data for preprocessing")

        # 8. Anomaly detection
        anomaly_scores = -isolation_forest.score_samples(preprocessed_data)
        threshold = np.percentile(anomaly_scores, 100 * (1 - contamination))
        is_anomaly = anomaly_scores > threshold

        # 9. Attack classification
        attack_preds = np.full(original_data_length, 'Normal', dtype=object)
        if np.any(is_anomaly):
            try:
                selected_features = selector.transform(preprocessed_data)
                encoded_preds = xgb_classifier.predict(selected_features[is_anomaly])
                decoded_preds = label_encoder.inverse_transform(encoded_preds)
                attack_preds[is_anomaly] = decoded_preds
            except Exception as e:
                logging.error(f"Classification failed: {str(e)}")
                attack_preds[is_anomaly] = 'Unknown_Attack'

        # 10. Compile results with network metadata
        # CRITICAL FIX: Ensure we're using the preserved network data
        # 10. Compile results with network metadata
        result_data = pd.DataFrame({
                    'timestamp': pd.to_datetime(cleaned_data.get('timestamp', pd.NaT)).fillna(pd.Timestamp.now()),
                    'source_ip': cleaned_data.get('source_ip', '0.0.0.0'),  # Use original IP data if available
                    'destination_ip': cleaned_data.get('destination_ip', '0.0.0.0'),  # Use original IP data if available
                    'source_port': cleaned_data.get('source_port', 0),  # Use original port data if available
                    'destination_port': cleaned_data.get('destination_port', 0),  # Use original port data if available
                    'protocol': cleaned_data.get('protocol', 'unknown'),
                    'service': cleaned_data.get('service', 'unknown'),
                    'anomaly_score': anomaly_scores,
                    'anomaly_status': np.where(is_anomaly, 'Anomalous', 'Normal'),
                    'attack_prediction': attack_preds
                })

        # Debug: Print sample of result data to verify IPs are present
        print("\nResult Data Sample (first 3 rows):")
        print(result_data[['source_ip', 'destination_ip']].head(3).to_string(index=False))

        # 11. Save full results
        result_data.to_csv('network_analysis_results.csv', index=False)

        # 12. Generate report
        print("\nSecurity Analysis Report:")
        print("=" * 85)
        print(result_data[['timestamp', 'source_ip', 'destination_ip', 
                        'service', 'anomaly_status', 'attack_prediction']].head(10).to_string(index=False))

        # 13. Print statistics
        stats = result_data['attack_prediction'].value_counts()
        print("\nTraffic Summary:")
        print(f"Total analyzed: {len(result_data)}")
        print(f"Normal traffic: {stats.get('Normal', 0)}")
        for attack, count in stats.items():
            if attack != 'Normal':
                print(f"{attack}: {count}")

        return result_data

    except Exception as e:
        logging.error(f"Critical failure: {str(e)}", exc_info=True)
        traceback.print_exc()
        return pd.DataFrame()



def update_model_with_latest_threats():
    """Update the model with the latest threats from OTX."""
    try:
        # Fetch new threats and generate synthetic data
        threats_df = fetch_network_threats()

        if not threats_df.empty:
            # Update both models with full paths
            update_model_with_new_threats(
                threats_df, 
                "/media/fady/MiNa/fnct/graduation/network/OneDrive_2_9-26-2024/CSV Files/new_dataset/isolation_forest_model.pkl"
            )
            update_model_with_new_threats(
                threats_df,
                "/media/fady/MiNa/fnct/graduation/network/OneDrive_2_9-26-2024/CSV Files/new_dataset/ensemble_model.pkl" #update ensemble model
            )
            print("Both models successfully updated with new threats")
            return True
        else:
            print("No new threats found for model update")
            return False

    except Exception as e:
        print(f"Error updating models with new threats: {str(e)}")
        return False




if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO,
                        format='%(asctime)s - %(levelname)s - %(message)s')
    try:
        print("start5")
        logging.info("Starting the program")
        #df = pd.read_csv("/media/fady/MiNa/fnct/graduation/network/OneDrive_2_9-26-2024/CSV Files/new_dataset/sample.csv")
        #df=data_cleaning(df)
        #print(df.info())
        #logging.info("New scenario handled")
        #folder="/kaggle/input/newdatset"
        #train_on_multiple_csvs(folder)
        #logging.info(f"Original columns: {df.columns.tolist()}")
        #data_train(df)
        #logging.info("Training completed")
        new_data = pd.read_csv("/media/fady/MiNa/fnct/graduation/network/OneDrive_2_9-26-2024/CSV Files/new_dataset/UNSW-NB15_4.csv")
        #logging.info("New data loaded")
        result = handle_new_scenario(new_data)
        #print_results_summary(result)
        #logging.info("New scenario handled")
        # real_time_detection_and_retraining()
    except Exception as e:
        logging.error(f"Unhandled exception: {str(e)}", exc_info=True)

        # real_time_detection_and_retraining()
    except Exception as e:
        logging.error(f"Unhandled exception: {str(e)}", exc_info=True)
