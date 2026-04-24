import pandas as pd
import os
import numpy as np

try:
    from sklearn.feature_selection import mutual_info_classif
    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False

LOG_FILE = os.path.join(os.path.dirname(__file__), "experiment_log.csv")

def run_analysis():
    print("--- ICMP Covert Channel: Advanced Quantitative Analysis ---")
    
    if not os.path.exists(LOG_FILE):
        print(f"Error: {LOG_FILE} not found. Please run the experimental generator first.")
        return

    try:
        with open(LOG_FILE, 'rb') as f:
            content = f.read().decode('utf-8', errors='ignore')
        
        import io
        
        expected_cols = ['timestamp', 'entropy', 'ttl_var', 'payload_size', 'interval', 'risk_score', 'label']
        df = pd.read_csv(io.StringIO(content), names=expected_cols, on_bad_lines='skip')
        
        # Remove any stray header row and rows that didn't parse correctly
        df = df[df['timestamp'] != 'timestamp']
        df = df.dropna(subset=['label'])
            
    except Exception as e:
        print(f"Error reading {LOG_FILE}: {e}")
        return
        
    print(f"Loaded {len(df)} packet events.")
    print(f"Label distribution: \n{df['label'].value_counts()}\n")

    # Drop non-numeric columns for correlation matrix
    df_numeric = df.drop(columns=['timestamp', 'label'], errors='ignore')
    
    print("--- 1. Linear Correlation Matrix (Pearson) ---")
    print(df_numeric.corr().round(2))
    print("")

    if HAS_SKLEARN and len(df) > 1 and len(df['label'].unique()) > 1:
        print("--- 2. Non-Linear Mutual Information Analysis ---")
        # Target needs to be numeric for mutual_info
        y = np.where(df['label'] == 'covert', 1, 0)
        X = df_numeric.fillna(0)
        
        mi_scores = mutual_info_classif(X, y, random_state=42)
        mi_series = pd.Series(mi_scores, index=X.columns).sort_values(ascending=False)
        print("Mutual Information with 'covert' label (Higher is better predictive power):")
        print(mi_series.round(4))
        print("")
    
    print("--- 3. Threshold Sensitivity Curve & Classification Performance ---")
    
    total_actual_covert = len(df[df['label'] == 'covert'])
    total_actual_benign = len(df[df['label'] == 'benign'])
    
    if total_actual_benign == 0 or total_actual_covert == 0:
        print("Warning: Dataset is one-sided. Cannot compute full TPR/FPR cleanly. Run --mode balanced.")
    
    thresholds = [0.3, 0.4, 0.5, 0.6, 0.7, 0.8]
    
    print(f"{'Threshold':<10} | {'TP':<6} | {'FP':<6} | {'TN':<6} | {'FN':<6} | {'TPR (Recall)':<15} | {'FPR':<15}")
    print("-" * 80)
    
    best_tpr_fpr_dist = float('inf')
    optimal_threshold = 0.6
    
    for thresh in thresholds:
        predicted_covert = df['risk_score'] >= thresh
        actual_covert = df['label'] == 'covert'
        actual_benign = df['label'] == 'benign'
        
        tp = len(df[(predicted_covert == True) & (actual_covert == True)])
        fp = len(df[(predicted_covert == True) & (actual_benign == True)])
        tn = len(df[(predicted_covert == False) & (actual_benign == True)])
        fn = len(df[(predicted_covert == False) & (actual_covert == True)])
        
        tpr = tp / total_actual_covert if total_actual_covert > 0 else 0
        fpr = fp / total_actual_benign if total_actual_benign > 0 else 0
        
        # Simple distance from ideal (TPR=1, FPR=0)
        dist = (1 - tpr)**2 + (0 - fpr)**2
        if dist < best_tpr_fpr_dist:
            best_tpr_fpr_dist = dist
            optimal_threshold = thresh
            
        print(f"> {thresh:<8.1f} | {tp:<6} | {fp:<6} | {tn:<6} | {fn:<6} | {tpr:<15.2%} | {fpr:<15.2%}")

    print(f"\nEmpirically Optimal Threshold bounded by data -> {optimal_threshold}")

if __name__ == "__main__":
    run_analysis()
