import json
from pathlib import Path

import joblib
import numpy as np
import tensorflow as tf
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from tensorflow.keras import Sequential
from tensorflow.keras.callbacks import EarlyStopping
from tensorflow.keras.layers import Dense, Dropout, Input

SEED = 42
np.random.seed(SEED)
tf.random.set_seed(SEED)

ROOT = Path(__file__).resolve().parents[3]
DATA_DIR = ROOT / "backend" / "ai_security" / "dataset" / "processed"
MODEL_DIR = ROOT / "backend" / "ai_security" / "models"
MODEL_DIR.mkdir(parents=True, exist_ok=True)


def main():
    print("1. Loading prepared EMBER dataset...")

    X = np.load(DATA_DIR / "X_ember.npy", mmap_mode="r")
    y = np.load(DATA_DIR / "y_ember.npy")

    if X.ndim != 2 or X.shape[0] != len(y):
        raise ValueError("Invalid feature or label dimensions.")

    if not np.isfinite(X).all():
        raise ValueError("Feature data contains invalid numeric values.")

    if set(np.unique(y)) != {0, 1}:
        raise ValueError("Expected labels 0 (benign) and 1 (malicious).")

    print("Dataset:", X.shape)
    print("Labels:", np.unique(y, return_counts=True))

    indices = np.arange(len(y))

    print("\n2. Creating stratified train/validation/test splits...")

    train_idx, remaining_idx = train_test_split(
        indices,
        test_size=0.30,
        random_state=SEED,
        stratify=y,
    )

    val_idx, test_idx = train_test_split(
        remaining_idx,
        test_size=0.50,
        random_state=SEED,
        stratify=y[remaining_idx],
    )

    np.savez(
        MODEL_DIR / "split_indices.npz",
        train=train_idx,
        validation=val_idx,
        test=test_idx,
    )

    X_train = np.asarray(X[train_idx], dtype=np.float32)
    X_val = np.asarray(X[val_idx], dtype=np.float32)
    X_test = np.asarray(X[test_idx], dtype=np.float32)

    y_train = y[train_idx].astype(np.float32)
    y_val = y[val_idx].astype(np.float32)
    y_test = y[test_idx].astype(np.int32)

    print("Training:", X_train.shape)
    print("Validation:", X_val.shape)
    print("Testing:", X_test.shape)

    print("\n3. Scaling features using training data only...")

    scaler = StandardScaler()
    X_train = scaler.fit_transform(X_train).astype(np.float32)
    X_val = scaler.transform(X_val).astype(np.float32)
    X_test = scaler.transform(X_test).astype(np.float32)

    joblib.dump(scaler, MODEL_DIR / "ember_scaler.joblib")

    print("\n4. Building the neural network...")

    model = Sequential([
        Input(shape=(X_train.shape[1],)),
        Dense(512, activation="relu"),
        Dropout(0.30),
        Dense(256, activation="relu"),
        Dropout(0.20),
        Dense(64, activation="relu"),
        Dense(1, activation="sigmoid"),
    ])

    model.compile(
        optimizer="adam",
        loss="binary_crossentropy",
        metrics=["accuracy"],
    )

    model.summary()

    early_stopping = EarlyStopping(
        monitor="val_loss",
        patience=4,
        restore_best_weights=True,
    )

    print("\n5. Training model...")

    history = model.fit(
        X_train,
        y_train,
        validation_data=(X_val, y_val),
        epochs=30,
        batch_size=256,
        callbacks=[early_stopping],
        verbose=1,
    )

    print("\n6. Evaluating on the held-out test set...")

    probabilities = model.predict(X_test, batch_size=256).ravel()
    predictions = (probabilities >= 0.5).astype(np.int32)

    metrics = {
        "test_records": int(len(y_test)),
        "feature_count": int(X_train.shape[1]),
        "accuracy": float(accuracy_score(y_test, predictions)),
        "precision": float(
            precision_score(y_test, predictions, zero_division=0)
        ),
        "recall": float(
            recall_score(y_test, predictions, zero_division=0)
        ),
        "f1_score": float(
            f1_score(y_test, predictions, zero_division=0)
        ),
        "roc_auc": float(roc_auc_score(y_test, probabilities)),
        "confusion_matrix": confusion_matrix(
            y_test, predictions
        ).tolist(),
        "epochs_completed": len(history.history["loss"]),
    }

    model.save(MODEL_DIR / "ember_mlp.keras")

    with (MODEL_DIR / "evaluation_metrics.json").open(
        "w", encoding="utf-8"
    ) as file:
        json.dump(metrics, file, indent=2)

    print("\nClassification report:")
    print(
        classification_report(
            y_test,
            predictions,
            target_names=["Benign", "Malicious"],
            zero_division=0,
        )
    )

    print("Test metrics:")
    print(json.dumps(metrics, indent=2))
    print("\nSaved model:", MODEL_DIR / "ember_mlp.keras")
    print("Saved scaler:", MODEL_DIR / "ember_scaler.joblib")
    print("Saved metrics:", MODEL_DIR / "evaluation_metrics.json")
    print("\nTraining and evaluation completed.")


if __name__ == "__main__":
    main()