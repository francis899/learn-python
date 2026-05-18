import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier

# 1. PREPARE TRAINING DATA: Define patterns for normal and anomalous logs
# In a real-world scenario, these would be pulled from a large dataset of server logs.
training_data = {
    "log_line": [
        "Status: 200, Path: /index.html, Method: GET",
        "Status: 200, Path: /contact, Method: GET",
        "Status: 200, Path: /products, Method: GET",
        "Status: 404, Path: /unknown_resource, Method: GET",
        "Status: 403, Path: /restricted_area, Method: POST",
        "Status: 500, Path: /error_page, Method: GET",
    ],
    "is_anomalous": [0, 0, 0, 1, 1, 1]  # 0 = Normal, 1 = Anomalous
}

# Create a DataFrame
df_train = pd.DataFrame(training_data)

# Feature Extraction: Convert text data into numerical vectors
vectorizer = TfidfVectorizer()
X_train = vectorizer.fit_transform(df_train["log_line"])
y_train = df_train["is_anomalous"]

# Initialize and train the AI Model (Random Forest Classifier)
model = RandomForestClassifier(n_estimators=100, random_state=42)
model.fit(X_train, y_train)
print("Security AI model trained on log patterns.\n")

# 2. EVALUATE NEW LOGS: Test the model with simulated incoming traffic
incoming_logs = [
    "Status: 200, Path: /about, Method: GET",
    "Status: 403, Path: /private_files, Method: POST",
    "Status: 200, Path: /home, Method: GET",
    "Status: 404, Path: /missing_link, Method: GET"
]

# Transform the incoming logs using the same vectorizer
X_new = vectorizer.transform(incoming_logs)

# Generate predictions
predictions = model.predict(X_new)

# 3. OUTPUT RESULTS
print("--- AI Security Monitoring Analysis ---")
for log, result in zip(incoming_logs, predictions):
    analysis = "ANOMALY DETECTED" if result == 1 else "NORMAL"
    print(f"Log Entry: {log}")
    print(f"Analysis: {analysis}\n")
