import xgboost as xgb
from sklearn.metrics import accuracy_score, precision_score, recall_score, confusion_matrix
import joblib
import numpy as np
import pandas as pd
from data_processor import DataProcessor

class ModelTrainer:
    def __init__(self):
        self.model = None
        self.data_processor = DataProcessor()
        
    def train_model(self):
        """Train the XGBoost model on NSL-KDD dataset"""
        # Download and preprocess data
        print("Downloading and preprocessing data...")
        self.data_processor.download_dataset()
        X_train, X_test, y_train_binary, y_test_binary, y_train, y_test = \
            self.data_processor.preprocess_data()
        
        # Define XGBoost parameters
        params = {
            'max_depth': 6,
            'learning_rate': 0.1,
            'n_estimators': 100,
            'objective': 'binary:logistic',
            'eval_metric': 'logloss',
            'use_label_encoder': False
        }
        
        # Train model
        print("Training XGBoost model...")
        self.model = xgb.XGBClassifier(**params)
        self.model.fit(X_train, y_train_binary)
        
        # Evaluate model
        y_pred = self.model.predict(X_test)
        
        # Calculate metrics
        accuracy = accuracy_score(y_test_binary, y_pred)
        precision = precision_score(y_test_binary, y_pred)
        recall = recall_score(y_test_binary, y_pred)
        conf_matrix = confusion_matrix(y_test_binary, y_pred)
        
        # Get feature importance
        feature_importance = self.model.feature_importances_
        
        # Save model and scaler
        print("Saving model and scaler...")
        joblib.dump(self.model, 'xgboost_model.joblib')
        joblib.dump(self.data_processor.scaler, 'scaler.joblib')
        
        return {
            'accuracy': accuracy,
            'precision': precision,
            'recall': recall,
            'confusion_matrix': conf_matrix,
            'feature_importance': feature_importance
        }
    
    def predict_packet(self, packet_data):
        """Predict whether a single packet is anomalous"""
        if self.model is None:
            raise ValueError("Model not trained. Call train_model() first.")
        
        # Prepare packet data
        X_packet = self.data_processor.prepare_single_packet(packet_data)
        
        # Make prediction
        prediction = self.model.predict(X_packet)
        probability = self.model.predict_proba(X_packet)
        
        return {
            'is_anomaly': bool(prediction[0]),
            'confidence': float(max(probability[0]))
        }
    
    @staticmethod
    def load_model():
        """Load a pre-trained model"""
        model = joblib.load('xgboost_model.joblib')
        scaler = joblib.load('scaler.joblib')
        return model, scaler

if __name__ == '__main__':
    trainer = ModelTrainer()
    metrics = trainer.train_model()
    print(f"\nModel trained successfully with {trainer.model.n_features_in_} input features")