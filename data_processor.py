import pandas as pd
import numpy as np
import requests
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
import os

class DataProcessor:
    def __init__(self):
        self.train_data = None
        self.test_data = None
        self.scaler = StandardScaler()
        
    def download_dataset(self):
        """Download NSL-KDD dataset"""
        # Create data directory if it doesn't exist
        data_dir = 'data'
        os.makedirs(data_dir, exist_ok=True)
        
        # URLs for the NSL-KDD dataset
        train_url = "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain%2B.txt"
        test_url = "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTest%2B.txt"
        
        # Column names for the dataset
        columns = [
            'duration', 'protocol_type', 'service', 'flag', 'src_bytes',
            'dst_bytes', 'land', 'wrong_fragment', 'urgent', 'hot',
            'num_failed_logins', 'logged_in', 'num_compromised', 'root_shell',
            'su_attempted', 'num_root', 'num_file_creations', 'num_shells',
            'num_access_files', 'num_outbound_cmds', 'is_host_login',
            'is_guest_login', 'count', 'srv_count', 'serror_rate',
            'srv_serror_rate', 'rerror_rate', 'srv_rerror_rate', 'same_srv_rate',
            'diff_srv_rate', 'srv_diff_host_rate', 'dst_host_count',
            'dst_host_srv_count', 'dst_host_same_srv_rate',
            'dst_host_diff_srv_rate', 'dst_host_same_src_port_rate',
            'dst_host_srv_diff_host_rate', 'dst_host_serror_rate',
            'dst_host_srv_serror_rate', 'dst_host_rerror_rate',
            'dst_host_srv_rerror_rate', 'attack_type', 'level'
        ]
        
        # Download and save datasets
        print("Downloading training dataset...")
        try:
            train_response = requests.get(train_url)
            train_response.raise_for_status()
            train_path = os.path.join(data_dir, 'KDDTrain+.txt')
            with open(train_path, 'wb') as f:
                f.write(train_response.content)
            
            print("Downloading testing dataset...")
            test_response = requests.get(test_url)
            test_response.raise_for_status()
            test_path = os.path.join(data_dir, 'KDDTest+.txt')
            with open(test_path, 'wb') as f:
                f.write(test_response.content)
            
            # Load datasets
            self.train_data = pd.read_csv(train_path, names=columns)
            self.test_data = pd.read_csv(test_path, names=columns)
            
            print(f"Successfully downloaded and loaded NSL-KDD dataset:\n"
                  f"Training samples: {len(self.train_data)}\n"
                  f"Testing samples: {len(self.test_data)}")
            
        except requests.exceptions.RequestException as e:
            raise Exception(f"Failed to download the dataset: {str(e)}")
        except Exception as e:
            raise Exception(f"Error processing the dataset: {str(e)}")
        
    def preprocess_data(self):
        """Preprocess the NSL-KDD dataset"""
        if self.train_data is None or self.test_data is None:
            raise ValueError("Dataset not loaded. Call download_dataset() first.")
        
        # Convert categorical features to numerical using one-hot encoding
        categorical_columns = ['protocol_type', 'service', 'flag']
        train_categorical = pd.get_dummies(self.train_data[categorical_columns])
        test_categorical = pd.get_dummies(self.test_data[categorical_columns])
        
        # Ensure test data has same columns as train data
        for col in train_categorical.columns:
            if col not in test_categorical.columns:
                test_categorical[col] = 0
        test_categorical = test_categorical[train_categorical.columns]
        
        # Get numerical columns
        numerical_columns = self.train_data.select_dtypes(include=['int64', 'float64']).columns
        numerical_columns = numerical_columns.drop(['level'])
        
        # Scale numerical features
        train_numerical = self.train_data[numerical_columns]
        test_numerical = self.test_data[numerical_columns]
        
        self.scaler.fit(train_numerical)
        train_numerical_scaled = self.scaler.transform(train_numerical)
        test_numerical_scaled = self.scaler.transform(test_numerical)
        
        # Combine numerical and categorical features
        X_train = np.hstack((train_numerical_scaled, train_categorical))
        X_test = np.hstack((test_numerical_scaled, test_categorical))
        
        # Prepare labels
        y_train = self.train_data['attack_type']
        y_test = self.test_data['attack_type']
        
        # Convert attack types to binary (normal vs attack)
        y_train_binary = (y_train != 'normal').astype(int)
        y_test_binary = (y_test != 'normal').astype(int)
        
        return X_train, X_test, y_train_binary, y_test_binary, y_train, y_test
    
    def prepare_single_packet(self, packet_data):
        """Prepare a single packet for prediction"""
        # Convert packet data to DataFrame
        packet_df = pd.DataFrame([packet_data])
        
        # Get numerical columns (same as in preprocess_data)
        numerical_columns = self.train_data.select_dtypes(include=['int64', 'float64']).columns
        numerical_columns = numerical_columns.drop(['level'])
        
        # Process categorical features
        categorical_columns = ['protocol_type', 'service', 'flag']
        packet_categorical = pd.get_dummies(packet_df[categorical_columns])
        
        # Get training categorical columns
        train_categorical = pd.get_dummies(self.train_data[categorical_columns])
        
        # Ensure all training categorical columns are present
        for col in train_categorical.columns:
            if col not in packet_categorical.columns:
                packet_categorical[col] = 0
        packet_categorical = packet_categorical[train_categorical.columns]
        
        # Scale numerical features
        packet_numerical = packet_df[numerical_columns]
        packet_numerical_scaled = self.scaler.transform(packet_numerical)
        
        # Combine features in the same order as training data
        X_packet = np.hstack((packet_numerical_scaled, packet_categorical))
        
        return X_packet