"""
CyberSentinel — XGBoost Model Training
Trains the phishing detection classifier and creates SHAP explainer.
"""

import os
import sys
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')
if hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(encoding='utf-8')
import json
import joblib  # type: ignore[import]
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix, classification_report
)

# Add project root to path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)

from features.extract_all import extract_for_training, ALL_FEATURE_NAMES


def load_dataset(csv_path=None):
    """Load the training dataset."""
    if csv_path is None:
        csv_path = os.path.join(PROJECT_ROOT, "data", "dataset.csv")
    
    if not os.path.exists(csv_path):
        print("⚠️  Dataset not found. Generating synthetic dataset...")
        from data.generate_dataset import generate_dataset
        generate_dataset(output_path=csv_path)
    
    df = pd.read_csv(csv_path)
    print(f"📊 Loaded dataset: {len(df)} samples")
    print(f"   Phishing: {(df['label'] == 1).sum()}")
    print(f"   Legitimate: {(df['label'] == 0).sum()}")
    return df


def train_model():
    """Full training pipeline."""
    print("\n" + "="*60)
    print("🛡️  CyberSentinel — Model Training")
    print("="*60)
    
    # ── 1. Load data ──────────────────────────────────
    print("\n📁 Step 1: Loading dataset...")
    df = load_dataset()
    
    # ── 2. Extract features ───────────────────────────
    print("\n🔍 Step 2: Extracting features...")
    feature_df = extract_for_training(
        urls=df['url'].tolist(),
        labels=df['label'].tolist(),
        use_whois=False,  # Skip network calls for synthetic data
        use_web=False,
    )
    
    # ── 3. Prepare X, y ──────────────────────────────
    print("\n🔧 Step 3: Preparing training data...")
    X = feature_df[ALL_FEATURE_NAMES].values
    y = feature_df['label'].values
    
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    
    print(f"   Training: {len(X_train)} samples")
    print(f"   Testing:  {len(X_test)} samples")
    
    # ── 4. Train XGBoost ─────────────────────────────
    print("\n🚀 Step 4: Training XGBoost classifier...")
    from xgboost import XGBClassifier  # type: ignore[import]
    
    model = XGBClassifier(
        n_estimators=200,
        max_depth=6,
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        reg_alpha=0.1,
        reg_lambda=1.0,
        random_state=42,
        eval_metric='logloss',
        use_label_encoder=False,
    )
    
    model.fit(
        X_train, y_train,
        eval_set=[(X_test, y_test)],
        verbose=False,
    )
    
    # ── 5. Evaluate ──────────────────────────────────
    print("\n📊 Step 5: Evaluating model...")
    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]
    
    accuracy = accuracy_score(y_test, y_pred)
    precision = precision_score(y_test, y_pred)
    recall = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)
    cm = confusion_matrix(y_test, y_pred)
    
    print(f"\n   {'Metric':<15} {'Score':>8}")
    print(f"   {'─'*25}")
    print(f"   {'Accuracy':<15} {accuracy:>8.4f}")
    print(f"   {'Precision':<15} {precision:>8.4f}")
    print(f"   {'Recall':<15} {recall:>8.4f}")
    print(f"   {'F1 Score':<15} {f1:>8.4f}")
    print(f"\n   Confusion Matrix:")
    print(f"   TN={cm[0][0]:>4}  FP={cm[0][1]:>4}")
    print(f"   FN={cm[1][0]:>4}  TP={cm[1][1]:>4}")
    
    print(f"\n   Full Classification Report:")
    print(classification_report(y_test, y_pred, target_names=["Legitimate", "Phishing"]))
    
    # ── 6. Feature importance ────────────────────────
    print("📈 Step 6: Top 15 most important features:")
    importance = model.feature_importances_
    feature_importance = sorted(
        zip(ALL_FEATURE_NAMES, importance),
        key=lambda x: x[1],
        reverse=True
    )
    for i, (name, imp) in enumerate(feature_importance[:15]):
        bar = "█" * int(imp * 100)
        print(f"   {i+1:>2}. {name:<30} {imp:.4f} {bar}")
    
    # ── 7. SHAP Explainer ────────────────────────────
    print("\n🔬 Step 7: Creating SHAP explainer...")
    import shap  # type: ignore[import]
    explainer = shap.TreeExplainer(model)
    
    # Quick validation
    test_sample = X_test[:1]
    shap_values = explainer.shap_values(test_sample)
    print(f"   SHAP values shape: {shap_values.shape}")
    print(f"   ✅ SHAP explainer working correctly")
    
    # ── 8. Save model artifacts ──────────────────────
    print("\n💾 Step 8: Saving model artifacts...")
    model_dir = os.path.join(PROJECT_ROOT, "model")
    
    model_path = os.path.join(model_dir, "model.pkl")
    explainer_path = os.path.join(model_dir, "explainer.pkl")
    meta_path = os.path.join(model_dir, "metadata.json")
    
    joblib.dump(model, model_path)
    joblib.dump(explainer, explainer_path)
    
    # Save metadata
    metadata = {
        "feature_names": ALL_FEATURE_NAMES,
        "num_features": len(ALL_FEATURE_NAMES),
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "n_train": len(X_train),
        "n_test": len(X_test),
        "model_params": model.get_params(),
    }
    with open(meta_path, 'w') as f:
        json.dump(metadata, f, indent=2, default=str)
    
    print(f"   ✅ Model saved: {model_path}")
    print(f"   ✅ Explainer saved: {explainer_path}")
    print(f"   ✅ Metadata saved: {meta_path}")
    
    print("\n" + "="*60)
    print(f"🎉 Training complete! Accuracy: {accuracy:.2%}")
    print("="*60 + "\n")
    
    return model, explainer


if __name__ == "__main__":
    train_model()
