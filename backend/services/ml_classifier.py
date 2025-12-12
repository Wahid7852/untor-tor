import numpy as np
import pickle
import os
from typing import List, Tuple
try:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.preprocessing import StandardScaler
    _SKLEARN_OK = True
except Exception:
    _SKLEARN_OK = False
from database.models import Flow
from config.settings import settings


class TorFlowClassifier:
    """ML classifier to detect Tor flows"""
    
    def __init__(self):
        self.model = None
        self.scaler = StandardScaler() if _SKLEARN_OK else None
        self.feature_names = [
            'iat_mean', 'iat_std', 'iat_min', 'iat_max',
            'burst_count', 'burst_duration',
            'throughput_mean', 'throughput_peak',
            'tcp_timestamp_mean', 'tcp_timestamp_std',
            'entropy_score',
            'packet_count', 'byte_count', 'duration'
        ]
        self.load_or_train()
    
    def load_or_train(self):
        if not _SKLEARN_OK:
            return
        if os.path.exists(settings.ML_MODEL_PATH):
            try:
                import warnings
                # Suppress sklearn version warnings when loading old models
                with warnings.catch_warnings():
                    warnings.filterwarnings('ignore', category=UserWarning, module='sklearn')
                    with open(settings.ML_MODEL_PATH, 'rb') as f:
                        data = pickle.load(f)
                        self.model = data['model']
                        self.scaler = data['scaler']
                return
            except Exception as e:
                print(f"Warning: Could not load existing model: {e}. Training new model...")
                pass
        
        self._train_default_model()
    
    def _train_default_model(self):
        if not _SKLEARN_OK:
            return
        n_samples = 2000
        X = np.random.rand(n_samples, len(self.feature_names))
        
        tor_indices = np.random.choice(n_samples, size=n_samples // 2, replace=False)
        
        X[tor_indices, 10] = np.random.uniform(0.6, 1.0, len(tor_indices))
        X[tor_indices, 0] = np.random.uniform(0.01, 0.15, len(tor_indices))
        X[tor_indices, 1] = np.random.uniform(0.001, 0.05, len(tor_indices))
        X[tor_indices, 4] = np.random.uniform(5, 50, len(tor_indices))
        X[tor_indices, 11] = np.random.uniform(50, 1000, len(tor_indices))
        X[tor_indices, 13] = np.random.uniform(1.0, 300.0, len(tor_indices))
        
        non_tor_indices = np.setdiff1d(np.arange(n_samples), tor_indices)
        X[non_tor_indices, 10] = np.random.uniform(0.0, 0.6, len(non_tor_indices))
        X[non_tor_indices, 1] = np.random.uniform(0.05, 0.5, len(non_tor_indices))
        
        y = np.zeros(n_samples)
        y[tor_indices] = 1
        
        X_scaled = self.scaler.fit_transform(X)
        
        self.model = RandomForestClassifier(
            n_estimators=200, 
            random_state=42,
            max_depth=10,
            min_samples_split=5
        )
        self.model.fit(X_scaled, y)
        
        os.makedirs(os.path.dirname(settings.ML_MODEL_PATH), exist_ok=True)
        with open(settings.ML_MODEL_PATH, 'wb') as f:
            pickle.dump({
                'model': self.model,
                'scaler': self.scaler
            }, f)
        
    
    def extract_features(self, flow: Flow) -> np.ndarray:
        features = []
        for name in self.feature_names:
            value = getattr(flow, name, 0.0)
            if value is None:
                value = 0.0
            features.append(float(value))
        return np.array(features).reshape(1, -1)
    
    def predict(self, flow: Flow) -> Tuple[bool, float]:
        if self.model and self.scaler:
            features = self.extract_features(flow)
            features_scaled = self.scaler.transform(features)
            prediction = self.model.predict(features_scaled)[0]
            probability = self.model.predict_proba(features_scaled)[0][1]
            return bool(prediction), float(probability)
        return self._heuristic_predict(flow)
    
    def predict_batch(self, flows: List[Flow], threshold: float = 0.4) -> List[Tuple[bool, float]]:
        if not flows:
            return []
        if self.model and self.scaler:
            X = np.array([self.extract_features(flow).flatten() for flow in flows])
            X_scaled = self.scaler.transform(X)
            probabilities = self.model.predict_proba(X_scaled)[:, 1]
            predictions = probabilities >= threshold
            return [(bool(p), float(prob)) for p, prob in zip(predictions, probabilities)]
        return [self._heuristic_predict(flow) for flow in flows]

    def _heuristic_predict(self, flow: Flow) -> Tuple[bool, float]:
        score = 0.0
        if getattr(flow, 'entropy_score', 0) and flow.entropy_score > 0.2:
            score += 0.4
        if getattr(flow, 'iat_std', None) is not None and flow.iat_std < 0.5:
            score += 0.2
        if getattr(flow, 'burst_count', 0) and flow.burst_count > 0:
            score += 0.2
        if getattr(flow, 'packet_count', 0) and flow.packet_count > 2:
            score += 0.1
        if getattr(flow, 'byte_count', 0) and getattr(flow, 'packet_count', 0):
            avg = flow.byte_count / max(flow.packet_count, 1)
            if 300 <= avg <= 2000:
                score += 0.1
        return (score >= 0.5, min(score, 0.95))

