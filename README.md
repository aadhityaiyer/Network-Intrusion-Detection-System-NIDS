# Network Intrusion Detection System (IDS)

A machine learning-based Intrusion Detection System using XGBoost algorithm with a modern web interface. This system provides real-time network monitoring, anomaly detection, and comprehensive visualization of network security metrics.

## Features

- Real-time network traffic monitoring
- Anomaly detection using XGBoost
- Interactive dashboard with visualizations
- Individual packet analysis
- Feature importance analysis
- User-friendly web interface

## Prerequisites

- Python 3.8 or higher
- pip (Python package installer)

## Installation

1. Clone the repository or download the files
2. Install the required dependencies:
   ```
   pip install -r requirements.txt
   ```

## Usage

1. Run the main application:
   ```
   python main.py
   ```
   This will:
   - Download and process the NSL-KDD dataset
   - Train the XGBoost model (if not already trained)
   - Start the web interface

2. Access the web interface:
   - Open your browser and navigate to `http://localhost:8501`
   - The interface provides four main sections:
     - Dashboard: Overview of system metrics and attack distribution
     - Real-time Monitoring: Live network traffic analysis
     - Anomaly Detection: Test individual packets
     - XGBoost Analysis: Model performance and feature importance

## Components

- `app.py`: Web interface implementation using Streamlit
- `data_processor.py`: Data preprocessing and feature engineering
- `model_trainer.py`: XGBoost model training and prediction
- `main.py`: Application entry point and setup

## Developers

Developed by Khushi and Aadhitya

## Note

This IDS uses the NSL-KDD dataset for training. The system will automatically download and process the dataset during the first run.