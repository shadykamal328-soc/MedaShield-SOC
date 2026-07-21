"""Temporary script to deeply inspect the trained model."""
import joblib, json, sys
import numpy as np

model = joblib.load("model/best_model.pkl")

print("=== MODEL TYPE ===")
print(f"Class: {type(model).__name__}")
print(f"Module: {type(model).__module__}")
print(f"Full: {type(model)}")

print("\n=== MODEL PARAMETERS (get_params) ===")
params = model.get_params()
for k, v in sorted(params.items()):
    print(f"  {k}: {v}")

print("\n=== MODEL ATTRIBUTES ===")
attrs = [a for a in dir(model) if not a.startswith("_")]
print(f"Public attributes count: {len(attrs)}")

# Check for classes
if hasattr(model, "classes_"):
    print(f"\nclasses_: {model.classes_}")
    print(f"n_classes_: {len(model.classes_)}")

if hasattr(model, "n_features_in_"):
    print(f"n_features_in_: {model.n_features_in_}")

if hasattr(model, "feature_names_in_"):
    print(f"feature_names_in_: {list(model.feature_names_in_)}")

if hasattr(model, "feature_importances_"):
    print(f"\nfeature_importances_ (shape): {model.feature_importances_.shape}")
    print("feature_importances_ (ranked):")
    cols = joblib.load("model/feature_cols.pkl")
    imp = model.feature_importances_
    indices = np.argsort(imp)[::-1]
    for i in range(len(indices)):
        idx = indices[i]
        print(f"  {i+1:2d}. {cols[idx]:25s} -> {imp[idx]:.6f}")

if hasattr(model, "n_estimators"):
    print(f"\nn_estimators: {model.n_estimators}")

if hasattr(model, "max_depth"):
    print(f"max_depth: {model.max_depth}")

if hasattr(model, "best_iteration"):
    print(f"best_iteration: {model.best_iteration}")

if hasattr(model, "objective"):
    print(f"objective: {model.objective}")

# XGBoost version
try:
    import xgboost
    print(f"\nxgboost version: {xgboost.__version__}")
except:
    pass

# sklearn version
try:
    import sklearn
    print(f"sklearn version: {sklearn.__version__}")
except:
    pass

# Booster internals
if hasattr(model, "get_booster"):
    booster = model.get_booster()
    print("\n=== BOOSTER DETAILS ===")
    config = json.loads(booster.save_config())
    learner = config.get("learner", {})
    learner_params = learner.get("learner_model_param", {})
    num_feat = learner_params.get("num_feature")
    num_class = learner_params.get("num_class")
    num_output = learner_params.get("num_output_group")
    print(f"num_feature: {num_feat}")
    print(f"num_class: {num_class}")
    print(f"num_output_group: {num_output}")

    gbtree = learner.get("gradient_booster", {})
    gbtree_params = gbtree.get("gbtree_model_param", {})
    num_trees = gbtree_params.get("num_trees")
    num_parallel = gbtree_params.get("num_parallel_tree")
    print(f"num_trees: {num_trees}")
    print(f"num_parallel_tree: {num_parallel}")

    obj = learner.get("objective", {})
    obj_name = obj.get("name")
    print(f"objective_name: {obj_name}")

    # Tree method and other training params
    train_params = learner.get("learner_train_param", {})
    if train_params:
        print("\n=== TRAINING PARAMETERS ===")
        for k, v in train_params.items():
            print(f"  {k}: {v}")

# Predict on a dummy sample
print("\n=== INFERENCE TEST ===")
import pandas as pd
cols = joblib.load("model/feature_cols.pkl")
dummy = pd.DataFrame([{c: 0.0 for c in cols}])
prob = model.predict_proba(dummy)
pred = model.predict(dummy)
print(f"Input shape: {dummy.shape}")
print(f"predict_proba output shape: {prob.shape}")
print(f"predict_proba output: {prob}")
print(f"predict output: {pred}")
print(f"Output classes: {model.classes_}")

# Model file size
import os
size_bytes = os.path.getsize("model/best_model.pkl")
print(f"\nModel file size: {size_bytes:,} bytes ({size_bytes/1024/1024:.2f} MB)")
