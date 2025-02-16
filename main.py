from sklearn.preprocessing import StandardScaler, OneHotEncoder
import numpy as np
import pandas as pd
from sklearn.metrics import classification_report
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.impute import SimpleImputer
from sklearn.feature_selection import VarianceThreshold
from sklearn.pipeline import Pipeline
from sklearn.compose import ColumnTransformer
import joblib
import logging
import os
from threat2 import fetch_network_threats, update_model_with_new_threats

# List of relevant features for anomaly detection (excluding IP addresses)
relevant_features = ['sport', 'dsport', 'state', 'dur', 'sbytes', 'dbytes',
                     'sttl', 'dttl', 'sloss', 'dloss', 'Sload', 'Dload', 'Spkts',
                     'Dpkts', 'swin', 'dwin', 'stcpb', 'dtcpb', 'smeansz', 'dmeansz',
                     'trans_depth', 'res_bdy_len', 'Sjit', 'Djit', 'Stime', 'Ltime',
                     'Sintpkt', 'Dintpkt', 'tcprtt', 'synack', 'ackdat']


def data_cleaning(df):
    logging.info("Starting data cleaning process")
    
    # Replace infinity values with NaN
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    
    # Handle missing numeric data
    numeric_cols = df.select_dtypes(include=['int64', 'float64']).columns
    categorical_cols = df.select_dtypes(exclude=['int64', 'float64']).columns
    if not numeric_cols.empty:
        # Convert non-numeric values (like ' ') to NaN
        df[numeric_cols] = df[numeric_cols].apply(pd.to_numeric, errors='coerce')
        
        # Apply SimpleImputer to handle missing values in numeric columns
        imputer = SimpleImputer(strategy='mean')
        df[numeric_cols] = imputer.fit_transform(df[numeric_cols])
        
        # Apply VarianceThreshold to remove features with low variance
        selector = VarianceThreshold(threshold=0.1)
        selected_features = selector.fit_transform(df[numeric_cols])
        selected_df = pd.DataFrame(
            selected_features,
            columns=numeric_cols[selector.get_support()],
            index=df.index
        )
    else:
        selected_df = pd.DataFrame(index=df.index)

    if not categorical_cols.empty:
        df[categorical_cols] = df[categorical_cols].fillna('Unknown')
    
    # Create 'label' column if it doesn't exist
    if 'label' not in df.columns:
        logging.warning("'label' column not found. Creating a default 'label' column.")
        df['label'] = 'Unknown'  # Assign a default value for 'label'
    # Only include columns that actually exist in the dataframe
    final_columns = [col for col in relevant_features if col in df.columns]
    final_columns.extend(
        [col for col in selected_df.columns if col not in final_columns])
    final_columns.extend(
        [col for col in df.columns if col not in final_columns])

    final_df = df[final_columns].copy()
    logging.info("Data cleaning process completed")

    return final_df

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


def data_train(df, label_column='label', attack_column='attack_cat'):

    if df.empty:

        logging.error("The input DataFrame is empty. Cannot proceed with training.")

        return None, None, None


    df = data_cleaning(df)


    logging.info(f"Available columns after data cleaning: {df.columns.tolist()}")


    # Ensure label_column and attack_column exist

    if label_column not in df.columns or attack_column not in df.columns:

        logging.error(f"Required columns '{label_column}' or '{attack_column}' not found in the DataFrame.")

        return None, None, None


    # Identify numeric and categorical columns, excluding label and attack columns

    feature_columns = [col for col in df.columns if col not in [label_column, attack_column]]

    numeric_features = df[feature_columns].select_dtypes(include=['int64', 'float64']).columns.tolist()

    categorical_features = df[feature_columns].select_dtypes(exclude=['int64', 'float64']).columns.tolist()

    # Convert all categorical columns to string type

    for col in categorical_features:

        df[col] = df[col].astype(str)


    X = df[feature_columns]

    y_label = df[label_column]

    y_attack = df[attack_column]


    # Train/test split

    X_train, X_test, y_train_label, y_test_label, y_train_attack, y_test_attack = train_test_split(

        X, y_label, y_attack, test_size=0.3, random_state=42

    )


    # Data Preprocessing pipeline

    numeric_transformer = Pipeline([

        ('imputer', SimpleImputer(strategy='mean')),

        ('scaler', StandardScaler())

    ])


    categorical_transformer = Pipeline([

        ('imputer', SimpleImputer(strategy='constant', fill_value='Unknown')),

        ('onehot', OneHotEncoder(handle_unknown='ignore'))

    ])


    preprocessor = ColumnTransformer(

        transformers=[

            ('num', numeric_transformer, numeric_features),

            ('cat', categorical_transformer, categorical_features)

        ])


    # Preprocess train and test data

    X_train_preprocessed = preprocessor.fit_transform(X_train)

    X_test_preprocessed = preprocessor.transform(X_test)


    # Ensure y_train_attack and y_test_attack don't contain NaN values

    y_train_attack = y_train_attack.fillna('Unknown')

    y_test_attack = y_test_attack.fillna('Unknown')


    # ------------------- Isolation Forest (Unsupervised Anomaly Detection using 'label') -------------------

    IF = IsolationForest(contamination=0.1, n_estimators=200, random_state=42)

    IF.fit(X_train_preprocessed)


    # Predict anomalies using the 'label' column

    y_pred_train = IF.predict(X_train_preprocessed)

    y_pred_test = IF.predict(X_test_preprocessed)


    # Convert predictions to binary (0 for inliers, 1 for outliers)

    y_pred_train_binary = np.where(y_pred_train == 1, 0, 1)

    y_pred_test_binary = np.where(y_pred_test == 1, 0, 1)

    print(f"\nIsolation Forest - Training Set Classification Report:")
    print(classification_report(y_train_label, y_pred_train_binary, target_names=['BENIGN', 'ATTACK']))

    print(f"\nIsolation Forest - Test Set Classification Report:")
    print(classification_report(y_test_label, y_pred_test_binary, target_names=['BENIGN', 'ATTACK']))

    # ------------------- Random Forest for Attack Type Classification using 'attack_cat' -------------------
    RF = RandomForestClassifier(n_estimators=200, random_state=42, class_weight='balanced')
    RF.fit(X_train_preprocessed, y_train_attack)

    # Cross-validation for robustness
    cv_scores = cross_val_score(RF, X_train_preprocessed, y_train_attack, cv=5)
    logging.info(f"Random Forest Cross-Validation Scores: {cv_scores}")
    logging.info(f"Random Forest Mean CV Score: {cv_scores.mean()}")

    # Classify anomalies detected by Isolation Forest
    anomaly_mask = (y_pred_test == 1)
    if anomaly_mask.sum() > 0:
       anomaly_X_test = X_test_preprocessed[anomaly_mask]
       anomaly_y_test_attack = y_test_attack[anomaly_mask]

       y_pred_rf = RF.predict(anomaly_X_test)

       print("\nRandom Forest - Classification of Anomalies by Attack Type:")
       print(f"\nClassification Report:")
       print(classification_report(anomaly_y_test_attack, y_pred_rf))

    else:
       logging.info("No anomalies detected for classification by Random Forest.")

    # Save models, preprocessor, and encoders
    joblib.dump(IF, '/media/fady/MiNa/fnct/graduation/network/OneDrive_2_9-26-2024/CSV Files/new_dataset/isolation_forest_model.pkl')
    joblib.dump(RF, '/media/fady/MiNa/fnct/graduation/network/OneDrive_2_9-26-2024/CSV Files/new_dataset/random_forest_model.pkl')
    joblib.dump(preprocessor, '/media/fady/MiNa/fnct/graduation/network/OneDrive_2_9-26-2024/CSV Files/new_dataset/preprocessor.pkl')
    joblib.dump(X_train.columns.tolist(), '/media/fady/MiNa/fnct/graduation/network/OneDrive_2_9-26-2024/CSV Files/new_dataset/features.pkl')

    return IF, RF, preprocessor
    

def handle_new_scenario(new_data, contamination=0.05):
    try:
        logging.info("Starting handle_new_scenario")

        # Load trained models and preprocessor
        isolation_forest = joblib.load("/media/fady/MiNa/fnct/graduation/network/OneDrive_2_9-26-2024/CSV Files/new_dataset/isolation_forest_model.pkl")
        preprocessor = joblib.load("/media/fady/MiNa/fnct/graduation/network/OneDrive_2_9-26-2024/CSV Files/new_dataset/preprocessor.pkl")
        rf_classifier = joblib.load("/media/fady/MiNa/fnct/graduation/network/OneDrive_2_9-26-2024/CSV Files/new_dataset/random_forest_model.pkl")

        # Store original IP and port data
        ip_port_columns = ['srcip', 'dstip', 'sport', 'dsport']
        original_ip_port_data = {col: new_data[col] for col in ip_port_columns if col in new_data.columns}

        logging.info(f"Sample of original IP and port data: {dict(zip(original_ip_port_data.keys(), [data[:5] for data in 	               original_ip_port_data.values()]))}")

        # Perform data cleaning on a copy of the data
        cleaned_data = data_cleaning(new_data.copy())

        # Create a copy of the cleaned data for preprocessing
        preprocess_data = cleaned_data.copy()

        # Replace 'missing' with np.nan for all columns
        preprocess_data = preprocess_data.replace('missing', np.nan)
        feature_columns = [col for col in new_data.columns if col not in ['label', 'attack_cat']]
        numeric_features = preprocess_data[feature_columns].select_dtypes(include=['int64', 'float64']).columns.tolist()

        # Get the list of columns that the preprocessor is expecting
        expected_columns = preprocessor.feature_names_in_

        # Add missing columns with default values (NaN for numeric, 'Unknown' for categorical)
        for col in expected_columns:
            if col not in preprocess_data.columns:
                if col in numeric_features:
                    preprocess_data[col] = np.nan
                else:
                    preprocess_data[col] = 'Unknown'

        # Ensure columns are in the correct order
        preprocess_data = preprocess_data[expected_columns]

        # Convert all categorical columns to string type
        categorical_features = preprocess_data.select_dtypes(exclude=['int64', 'float64']).columns
        for col in categorical_features:
            preprocess_data[col] = preprocess_data[col].astype(str)

        logging.info(f"Final preprocess_data columns before preprocessing: {preprocess_data.columns.tolist()}")

        # Preprocess the data
        preprocessed_data = preprocessor.transform(preprocess_data)


        anomaly_scores = -isolation_forest.score_samples(preprocessed_data)

        # Calculate threshold based on contamination
        threshold = np.percentile(anomaly_scores, 100 * (1 - contamination))

        # Predict anomalies
        predictions = (anomaly_scores > threshold).astype(int)
        predictions = np.where(predictions == 1, -1, 1)  # Convert to -1 for anomaly, 1 for normal

        # Make attack classification predictions
        attack_predictions = rf_classifier.predict(preprocessed_data)

        # Create results DataFrame
        result_data = pd.DataFrame({
            'anomaly': predictions,
            'anomaly_score': anomaly_scores,
            'attack_prediction': attack_predictions
        })

        # Add original IP/port data if available
        for col, data in original_ip_port_data.items():
            result_data[col] = data

        # Print analysis summary
        print("\nTraffic Analysis Summary:")
        print(f"Total traffic analyzed: {len(result_data)}")
        print(f"Normal traffic: {sum(predictions == 1)} ({sum(predictions == 1) / len(predictions) * 100:.2f}%)")
        print(f"Anomalous traffic: {sum(predictions == -1)} ({sum(predictions == -1) / len(predictions) * 100:.2f}%)")

        # Print attack type distribution
        attack_distribution = pd.Series(attack_predictions).value_counts()
        print("\nAttack Type Distribution:")
        for attack_type, count in attack_distribution.items():
            print(f"{attack_type}: {count} ({count / len(attack_predictions) * 100:.2f}%)")

        return result_data

    except Exception as e:
        logging.error(f"Error in handle_new_scenario: {str(e)}", exc_info=True)
        raise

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
                "/media/fady/MiNa/fnct/graduation/network/OneDrive_2_9-26-2024/CSV Files/new_dataset/random_forest_model.pkl"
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
        logging.info("Starting the program")
        #df = pd.read_csv("/media/fady/MiNa/fnct/graduation/network/OneDrive_2_9-26-2024/CSV Files/new_dataset/UNSW-NB15_2.csv")
        #df=data_cleaning(df)
        #print(df.info())
        #folder="/media/fady/MiNa/fnct/graduation/network/OneDrive_2_9-26-2024/CSV Files/new_dataset/"
        #train_on_multiple_csvs(folder)
        #logging.info(f"Original columns: {df.columns.tolist()}")
        #data_train(df)
        #logging.info("Training completed")
        # Add periodic model updates
        #update_model_with_latest_threats()
        
        # Continue with your existing code...
        #new_data = pd.read_csv("/media/fady/MiNa/fnct/graduation/network/OneDrive_2_9-26-2024/CSV Files/new_dataset/UNSW-NB15_4.csv")
        #logging.info("New data loaded")
        #result = handle_new_scenario(new_data) make the prediction on new data

    except Exception as e:
        logging.error(f"Unhandled exception: {str(e)}", exc_info=True)

