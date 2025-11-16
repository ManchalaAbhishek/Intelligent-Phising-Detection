import hashlib
import sqlite3
import pandas as pd
import numpy as np
import re
import streamlit as st
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
import joblib
import nltk
from nltk.corpus import stopwords
import json
import os

# --- Configuration ---
nltk.download('stopwords')
STOPWORDS = set(stopwords.words("english"))

# --- Database Setup ---
def init_db():
    conn = sqlite3.connect("users.db", check_same_thread=False)
    cursor = conn.cursor()
    cursor.execute('''CREATE TABLE IF NOT EXISTS users 
                     (id INTEGER PRIMARY KEY, 
                      username TEXT UNIQUE, 
                      password TEXT,
                      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''')
    conn.commit()
    return conn, cursor

conn, cursor = init_db()

# --- Authentication ---
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

def register_user(username, password):
    try:
        hashed_pw = hash_password(password)
        cursor.execute("INSERT INTO users (username, password) VALUES (?, ?)", 
                      (username, hashed_pw))
        conn.commit()
        return True
    except sqlite3.IntegrityError:
        return False

def login_user(username, password):
    hashed_pw = hash_password(password)
    cursor.execute("SELECT * FROM users WHERE username=? AND password=?", 
                 (username, hashed_pw))
    return cursor.fetchone() is not None

# --- Text Processing ---
def clean_email_body(email_body):
    if not isinstance(email_body, str):
        return ""
    email_body = re.sub(r'[^a-zA-Z\s]', '', email_body)
    email_body = ' '.join([word.lower() for word in email_body.split() 
                         if word.lower() not in STOPWORDS])
    return email_body

# --- Model Functions ---
def create_model():
    """Create a simple but robust model pipeline"""
    return Pipeline([
        ('tfidf', TfidfVectorizer(
            preprocessor=clean_email_body,
            max_features=1000,
            stop_words='english'
        )),
        ('classifier', RandomForestClassifier(
            n_estimators=50,
            random_state=42
        ))
    ])

def train_model(df):
    """Train model with proper error handling"""
    if not isinstance(df, pd.DataFrame):
        return None, "Input must be a pandas DataFrame"
    
    required_cols = {'email_body', 'label'}
    if not required_cols.issubset(df.columns):
        return None, f"Data must contain {required_cols}"
    
    try:
        # Preprocess data
        df = df.copy()
        df['email_body'] = df['email_body'].astype(str)
        df['label'] = df['label'].astype(int)
        df = df.dropna()
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            df['email_body'], df['label'], test_size=0.2, random_state=42
        )
        
        # Train model
        model = create_model()
        model.fit(X_train, y_train)
        
        # Evaluate
        y_pred = model.predict(X_test)
        report = classification_report(y_test, y_pred, output_dict=True)
        
        # Save model and metrics
        joblib.dump(model, 'phishing_model.pkl')
        metrics = {
            'accuracy': report['accuracy'],
            'precision': report['weighted avg']['precision'],
            'recall': report['weighted avg']['recall'],
            'f1': report['weighted avg']['f1-score']
        }
        with open('model_metrics.json', 'w') as f:
            json.dump(metrics, f)
            
        return model, metrics
        
    except Exception as e:
        return None, f"Training failed: {str(e)}"

def predict_email(model, email_text):
    """Make prediction with proper error handling"""
    if not model or not hasattr(model, 'predict'):
        return "Model not ready", 0.0
    
    if not email_text or not isinstance(email_text, str):
        return "Invalid input", 0.0
    
    try:
        # Ensure input is in correct format
        proba = model.predict_proba([email_text])[0]
        prediction = model.predict([email_text])[0]
        confidence = max(proba)
        return ("Phishing" if prediction == 1 else "Safe"), confidence
    except Exception:
        return "Error in prediction", 0.0

# --- UI Components ---
def setup_page():
    st.set_page_config(
        page_title="PhishShield AI",
        page_icon="🛡️",
        layout="wide"
    )

def show_login():
    st.title("🔐 PhishShield Login")
    with st.form("login_form"):
        username = st.text_input("Username")
        password = st.text_input("Password", type="password")
        submitted = st.form_submit_button("Login")
        
        if submitted:
            if login_user(username, password):
                st.session_state.logged_in = True
                st.session_state.username = username
                st.rerun()
            else:
                st.error("Invalid credentials")

def show_register():
    st.title("📝 Create Account")
    with st.form("register_form"):
        username = st.text_input("Username")
        password = st.text_input("Password", type="password")
        confirm = st.text_input("Confirm Password", type="password")
        submitted = st.form_submit_button("Register")
        
        if submitted:
            if password == confirm:
                if register_user(username, password):
                    st.success("Account created! Please login")
                else:
                    st.error("Username exists")
            else:
                st.error("Passwords don't match")

def show_dashboard():
    st.title(f"🛡️ Welcome, {st.session_state.username}")
    
    # Load model
    model = load_model()
    
    # Navigation tabs
    tab1, tab2, tab3 = st.tabs(["Email Analyzer", "Batch Processor", "Model Management"])
    
    with tab1:
        st.header("📧 Single Email Analysis")
        email_text = st.text_area("Paste email content:", height=250)
        
        if st.button("Analyze", type="primary"):
            if email_text:
                result, confidence = predict_email(model, email_text)
                if result == "Phishing":
                    st.error(f"🚨 {result} ({confidence:.0%} confidence)")
                else:
                    st.success(f"✅ {result} ({confidence:.0%} confidence)")
            else:
                st.warning("Please enter email content")
    
    with tab2:
        st.header("📁 Batch Processing")
        uploaded_file = st.file_uploader("Upload CSV file with 'email_body' column", type=["csv"])
        
        if uploaded_file:
            try:
                df = pd.read_csv(uploaded_file)
                if 'email_body' in df.columns:
                    if st.button("Process Batch"):
                        results = []
                        for email in df['email_body']:
                            result, _ = predict_email(model, str(email))
                            results.append(result)
                        df['prediction'] = results
                        st.dataframe(df)
                else:
                    st.error("CSV needs 'email_body' column")
            except Exception as e:
                st.error(f"Error reading file: {str(e)}")
    
    with tab3:
        st.header("🤖 Model Management")
        
        # Display current metrics
        if os.path.exists('model_metrics.json'):
            with open('model_metrics.json') as f:
                metrics = json.load(f)
            st.metric("Accuracy", f"{metrics['accuracy']:.1%}")
            st.metric("Precision", f"{metrics['precision']:.1%}")
            st.metric("Recall", f"{metrics['recall']:.1%}")
            st.metric("F1 Score", f"{metrics['f1']:.1%}")
        
        # Model training section
        st.subheader("Train New Model")
        train_file = st.file_uploader("Upload training data (CSV)", type=["csv"])
        
        if train_file:
            try:
                train_df = pd.read_csv(train_file)
                st.write("Data preview:")
                st.dataframe(train_df.head())
                
                if st.button("Train Model"):
                    with st.spinner("Training..."):
                        new_model, metrics = train_model(train_df)
                        if new_model:
                            st.session_state.model = new_model
                            st.success("Model trained successfully!")
                            st.json(metrics)
                        else:
                            st.error(metrics)
            except Exception as e:
                st.error(f"Error loading training data: {str(e)}")
        
        if st.button("Logout"):
            st.session_state.clear()
            st.rerun()

@st.cache_resource
def load_model():
    """Load or create model with proper error handling"""
    try:
        if os.path.exists('phishing_model.pkl'):
            model = joblib.load('phishing_model.pkl')
            # Test if model works
            try:
                model.predict(["test email"])
                return model
            except:
                pass
    except:
        pass
    
    # Create simple default model
    dummy_data = pd.DataFrame({
        'email_body': [
            'urgent click here', 
            'verify your account',
            'meeting tomorrow',
            'your report is attached',
            'claim your prize',
            'project update required'
        ],
        'label': [1, 1, 0, 0, 1, 0]
    })
    
    model = create_model()
    model.fit(dummy_data['email_body'], dummy_data['label'])
    return model

# --- Main App ---
def main():
    setup_page()
    
    if "logged_in" not in st.session_state:
        st.session_state.logged_in = False
    
    if not st.session_state.logged_in:
        menu = st.sidebar.radio("Menu", ["Login", "Register"])
        if menu == "Login":
            show_login()
        else:
            show_register()
    else:
        show_dashboard()

if __name__ == '__main__':
    main()