from model_trainer import ModelTrainer
import subprocess
import os

def setup_environment():
    """Setup the environment and train the model"""
    print("Setting up IDS environment...")
    
    # Check if model already exists
    if not os.path.exists('xgboost_model.joblib'):
        print("Training new model...")
        trainer = ModelTrainer()
        metrics = trainer.train_model()
        
        print("\nModel Training Results:")
        print(f"Accuracy: {metrics['accuracy']:.4f}")
        print(f"Precision: {metrics['precision']:.4f}")
        print(f"Recall: {metrics['recall']:.4f}")
    else:
        print("Using existing model...")

def start_application():
    """Start the Streamlit application"""
    print("\nStarting IDS Web Interface...")
    subprocess.run(["streamlit", "run", "app.py"])

if __name__ == "__main__":
    # Setup environment and train model
    setup_environment()
    
    # Start the web application
    start_application()