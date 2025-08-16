import streamlit as st
import pandas as pd
import numpy as np
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime
import time
import requests
import joblib
from network_monitor import NetworkMonitor

# Initialize network monitor
if 'network_monitor' not in st.session_state:
    st.session_state.network_monitor = NetworkMonitor()

# Page configuration
st.set_page_config(
    page_title="Network Intrusion Detection System",
    page_icon="🛡️",
    layout="wide"
)

# Custom CSS for styling
st.markdown("""
<style>
.main {
    background-color: #1e1e1e;
    color: #ffffff;
}
.stApp {
    background-color: #1e1e1e;
    color: #ffffff;
}
.css-1d391kg {
    padding: 2rem 1rem;
}
.stSidebar {
    background-color: #2d2d2d;
    color: #ffffff;
}
.credit-footer {
    position: fixed;
    bottom: 0;
    right: 0;
    padding: 10px;
    background-color: rgba(45, 45, 45, 0.9);
    color: #ffffff;
    border-radius: 5px;
    margin: 10px;
    font-size: 0.8em;
}
.stButton button {
    background-color: #4a4a4a;
    color: #ffffff;
}
.stSelectbox > div > div {
    background-color: #2d2d2d;
    color: #ffffff;
}
</style>
""", unsafe_allow_html=True)

# Sidebar navigation
st.sidebar.title("🛡️ IDS Dashboard")
page = st.sidebar.selectbox(
    "Navigation",
    ["Dashboard", "Real-time Monitoring", "Anomaly Detection", "XGBoost Analysis"]
)

# Credit footer
st.markdown(
    '<div class="credit-footer">Developed by Khushi and Aadhitya</div>',
    unsafe_allow_html=True
)

# Dashboard page
if page == "Dashboard":
    st.title("Network Intrusion Detection System")
    
    # Get current statistics
    stats = st.session_state.network_monitor.get_statistics()
    
    # Dashboard layout with metrics and charts
    col1, col2, col3 = st.columns(3)
    
    with col1:
        st.metric("Total Packets Analyzed", stats['total_packets'])
    with col2:
        st.metric("Anomalies Detected", stats['anomaly_count'])
    with col3:
        st.metric("Detection Rate", f"{stats['detection_rate']:.2%}")
    
    # Recent activity chart
    st.subheader("Recent Network Activity")
    recent_packets = st.session_state.network_monitor.get_recent_packets(100)
    
    if recent_packets:
        df = pd.DataFrame(recent_packets)
        df['type'] = df['is_anomaly'].map({True: 'Anomaly', False: 'Normal'})
        df['confidence'] = df['confidence'].apply(lambda x: f"{x:.2%}")
        
        # Create time series chart
        fig = go.Figure()
        fig.add_trace(go.Scatter(
            x=[p['timestamp'] for p in recent_packets],
            y=[p['confidence'] for p in recent_packets],
            mode='lines+markers',
            name='Confidence',
            marker=dict(
                color=[('red' if p['is_anomaly'] else 'green') for p in recent_packets]
            )
        ))
        fig.update_layout(
            title='Packet Analysis Confidence Over Time',
            xaxis_title='Time',
            yaxis_title='Confidence',
            height=400
        )
        st.plotly_chart(fig, use_container_width=True)

# Real-time Monitoring page
elif page == "Real-time Monitoring":
    st.title("Real-time Network Monitoring")
    
    # Real-time monitoring controls
    monitoring_active = st.toggle("Enable Real-time Monitoring")
    
    if monitoring_active:
        # Start packet capture if not already running
        if not st.session_state.network_monitor.is_capturing:
            st.session_state.network_monitor.start_capture()
        
        placeholder = st.empty()
        chart_placeholder = st.empty()
        table_placeholder = st.empty()
        
        while monitoring_active:
            # Get and analyze packets from the queue
            recent_packets = st.session_state.network_monitor.get_recent_packets(20)
            
            # Create DataFrame from recent packets
            if recent_packets:
                df = pd.DataFrame([
                    {
                        'timestamp': p.get('timestamp', datetime.now()),
                        'is_anomaly': p.get('is_anomaly', False),
                        'confidence': p.get('confidence', 0.0)
                    } for p in recent_packets
                ])
            else:
                df = pd.DataFrame(columns=['timestamp', 'is_anomaly', 'confidence'])
            
            # Update metrics
            stats = st.session_state.network_monitor.get_statistics()
            with placeholder.container():
                col1, col2, col3 = st.columns(3)
                col1.metric("Total Packets", stats['total_packets'])
                col2.metric("Anomalies", stats['anomaly_count'])
                col3.metric("Detection Rate", f"{stats['detection_rate']:.2%}")
            
            # Update chart
            with chart_placeholder.container():
                fig = go.Figure()
                fig.add_trace(go.Scatter(
                    x=[p['timestamp'] for p in recent_packets],
                    y=[p['confidence'] for p in recent_packets],
                    mode='lines+markers',
                    name='Confidence',
                    marker=dict(
                        color=[('red' if p['is_anomaly'] else 'green') for p in recent_packets]
                    )
                ))
                fig.update_layout(
                    title='Live Packet Analysis',
                    xaxis_title='Time',
                    yaxis_title='Confidence',
                    height=400
                )
                st.plotly_chart(fig, use_container_width=True)
            
            # Update table
            with table_placeholder.container():
                st.dataframe(
                    df[['timestamp', 'is_anomaly', 'confidence']].tail(5),
                    hide_index=True
                )
            
            time.sleep(1)  # Update every second

# Anomaly Detection page
elif page == "Anomaly Detection":
    st.title("Packet Anomaly Detection")
    
    # File upload section
    st.subheader("Upload Test Packets")
    uploaded_file = st.file_uploader("Choose a CSV file", type="csv")
    
    # Manual packet entry
    st.subheader("Manual Packet Entry")
    st.text("Enter packet details for analysis")
    
    with st.form("packet_analysis_form"):
        col1, col2 = st.columns(2)
        
        with col1:
            duration = st.number_input("Duration", min_value=0, value=0)
            protocol_type = st.selectbox("Protocol Type", ["tcp", "udp", "icmp"])
            service = st.selectbox("Service", ["http", "ftp", "smtp", "ssh"])
            src_bytes = st.number_input("Source Bytes", min_value=0, value=0)
            dst_bytes = st.number_input("Destination Bytes", min_value=0, value=0)
        
        with col2:
            count = st.number_input("Connection Count", min_value=0, value=0)
            srv_count = st.number_input("Same Service Count", min_value=0, value=0)
            serror_rate = st.slider("SYN Error Rate", 0.0, 1.0, 0.0)
            rerror_rate = st.slider("REJ Error Rate", 0.0, 1.0, 0.0)
            same_srv_rate = st.slider("Same Service Rate", 0.0, 1.0, 1.0)
        
        analyze_button = st.form_submit_button("Analyze Packet")
        
        if analyze_button:
            # Prepare packet data
            packet = {
                'duration': duration,
                'protocol_type': protocol_type,
                'service': service,
                'flag': 'SF',  # Default to normal connection
                'src_bytes': src_bytes,
                'dst_bytes': dst_bytes,
                'land': 0,
                'wrong_fragment': 0,
                'urgent': 0,
                'hot': 0,
                'num_failed_logins': 0,
                'logged_in': 1,
                'num_compromised': 0,
                'root_shell': 0,
                'su_attempted': 0,
                'num_root': 0,
                'num_file_creations': 0,
                'num_shells': 0,
                'num_access_files': 0,
                'num_outbound_cmds': 0,
                'is_host_login': 0,
                'is_guest_login': 0,
                'count': count,
                'srv_count': srv_count,
                'serror_rate': serror_rate,
                'srv_serror_rate': serror_rate,
                'rerror_rate': rerror_rate,
                'srv_rerror_rate': rerror_rate,
                'same_srv_rate': same_srv_rate,
                'diff_srv_rate': 1 - same_srv_rate,
                'srv_diff_host_rate': 0,
                'dst_host_count': count,
                'dst_host_srv_count': srv_count,
                'dst_host_same_srv_rate': same_srv_rate,
                'dst_host_diff_srv_rate': 1 - same_srv_rate,
                'dst_host_same_src_port_rate': same_srv_rate,
                'dst_host_srv_diff_host_rate': 0,
                'dst_host_serror_rate': serror_rate,
                'dst_host_srv_serror_rate': serror_rate,
                'dst_host_rerror_rate': rerror_rate,
                'dst_host_srv_rerror_rate': rerror_rate
            }
            
            # Analyze packet
            result = st.session_state.network_monitor.analyze_packet(packet)
            
            # Display results
            st.subheader("Analysis Results")
            result_col1, result_col2 = st.columns(2)
            
            with result_col1:
                st.metric(
                    "Detection Result",
                    "Anomaly Detected" if result['is_anomaly'] else "Normal Traffic",
                    delta="Alert" if result['is_anomaly'] else "Safe"
                )
            
            with result_col2:
                st.metric(
                    "Confidence Score",
                    f"{result['confidence']:.2%}"
                )
            
            # Add packet to history
            st.success("Packet analyzed and added to monitoring history!")

# XGBoost Analysis page
elif page == "XGBoost Analysis":
    st.title("XGBoost Model Analysis")
    
    # Load model and get metrics
    model, _ = NetworkMonitor().model, NetworkMonitor().scaler
    
    # Model performance metrics
    st.subheader("Model Performance")
    col1, col2, col3 = st.columns(3)
    
    # Get feature names from model
    feature_names = model.get_booster().feature_names
    feature_importance = model.feature_importances_
    
    # Sort features by importance
    feature_importance_dict = dict(zip(feature_names, feature_importance))
    sorted_features = dict(sorted(feature_importance_dict.items(), key=lambda x: x[1], reverse=True))
    
    # Take top 10 features
    top_features = list(sorted_features.items())[:10]
    
    # Create DataFrame for visualization
    feature_data = pd.DataFrame({
        'Feature': [f[0] for f in top_features],
        'Importance': [f[1] for f in top_features]
    })
    
    # Display metrics
    with col1:
        st.metric("Model Type", "XGBoost Classifier")
    with col2:
        st.metric("Number of Features", len(feature_names))
    with col3:
        st.metric("Top Feature", feature_data['Feature'].iloc[0])
    
    # Feature importance plot
    st.subheader("Top 10 Feature Importance")

    fig = px.bar(feature_data, x='Feature', y='Importance',
                 color='Importance',
                 color_continuous_scale='Viridis')
    st.plotly_chart(fig, use_container_width=True)