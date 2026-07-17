"""Model loading and prediction, isolated from app.py. Coordinates the three
detection layers:

  Layer 1 - RandomForest (multi-class or binary): identifies attack type from IMU/GPS
  Layer 2 - IsolationForest (anomaly): flags statistical outliers even outside
            the scenarios the primary model was trained on
  Layer 3 - Rule engine (rule_engine.py): direct checks on raw fields
            (RSSI, mode, parameters) for scenarios without training data yet

The final result merges all three: if any layer detects an attack with enough
confidence, it wins. A known ML classification takes priority, then the rule
engine, then an anomaly-only signal surfaces as "unclassified" rather than
being discarded.
"""

import os
import time
import numpy as np

try:
    import joblib
except ImportError:
    joblib = None

try:
    from config import AI_MODEL_PATH as MODEL_PATH
except ImportError:
    MODEL_PATH = "mirsad_ai_brain_full.pkl"

PROTOCOL_MODEL_PATH = "mirsad_protocol_brain.pkl"

from rule_engine import RuleEngine
from protocol_features import extract_window_features, WINDOW_SIZE as PROTOCOL_WINDOW_SIZE

# Must match the class numbering used in train_mirsad_ai.py exactly.
ATTACK_TYPE_NAMES = {
    0: None,                      # Normal / no attack
    1: "gps_spoofing",
    2: "signal_jamming",
    3: "command_injection",
    4: "mavlink_flooding",
}

ATTACK_TYPE_LABELS_AR = {
    "gps_spoofing": "تزييف GPS",
    "signal_jamming": "تشويش الإشارة",
    "command_injection": "حقن أوامر",
    "parameter_tampering": "التلاعب بالمعاملات",
    "mavlink_flooding": "إغراق رسائل MAVLink",
    "unclassified_anomaly": "نمط غير معروف (Anomaly)",
}


class AIEngine:
    def __init__(self, model_path=MODEL_PATH, protocol_model_path=PROTOCOL_MODEL_PATH):
        self.model = None
        self.anomaly_model = None
        self.features = None
        self.is_multiclass = False
        self.rule_engine = RuleEngine()

        self.protocol_model = None
        self.protocol_features = None
        self._ml_attack_candidate = None
        self._ml_attack_streak = 0

        self.last_prediction = self._empty_result()
        self._load(model_path)
        self._load_protocol(protocol_model_path)

    @staticmethod
    def _empty_result():
        return {
            'attack_detected': False,
            'attack_type': None,
            'attack_type_ar': None,
            'confidence': 0.0,
            'source': None,          # 'ml' | 'rule' | 'anomaly'
            'reason': None,
        }

    def _load(self, model_path):
        if not joblib:
            print("[ai_engine] joblib not installed - AI engine disabled.")
            return
        if not os.path.exists(model_path):
            print(f"[ai_engine] model file not found ({model_path}) - dashboard will run "
                  f"without ML detection until it is trained (rule engine keeps working).")
            return
        try:
            mtime = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(os.path.getmtime(model_path)))
            brain = joblib.load(model_path)
            self.model = brain['model']
            self.features = brain['features']
            self.anomaly_model = brain.get('anomaly_model')  # may be None for an older model
            self.is_multiclass = len(getattr(self.model, 'classes_', [0, 1])) > 2
            mode = "multi-class" if self.is_multiclass else "binary"
            print(f"[ai_engine] loaded model ({mode}), trained {mtime}")
            print(f"[ai_engine] classes: {list(getattr(self.model, 'classes_', []))}")
            print(f"[ai_engine] anomaly layer: {'loaded' if self.anomaly_model is not None else 'not present (retrain to enable)'}")
        except Exception as e:
            print(f"[ai_engine] failed to load model: {e}")

    def _load_protocol(self, model_path):
        if not joblib or not os.path.exists(model_path):
            print(f"[ai_engine] protocol model not found ({model_path}) - "
                  f"drop data into Mirsad_Data/incoming_datasets/<scenario>/ and run retrain_all.py.")
            return
        try:
            brain = joblib.load(model_path)
            self.protocol_model = brain['model']
            self.protocol_features = brain['features']
            print(f"[ai_engine] loaded protocol layer (Layer 4), classes: "
                  f"{list(getattr(self.protocol_model, 'classes_', []))}")
        except Exception as e:
            print(f"[ai_engine] failed to load protocol model: {e}")

    def is_ready(self):
        return self.model is not None and self.features is not None

    # ------------------------------------------------------------------
    def predict(self, telemetry: dict, msg_id_window=None) -> dict:
        ml_result = self._predict_ml(telemetry)
        rule_result = self.rule_engine.evaluate(telemetry)
        protocol_result = self._predict_protocol(msg_id_window)

        final = self._combine(ml_result, rule_result, protocol_result)
        self.last_prediction = final
        return final

    def _predict_protocol(self, msg_id_window):
        result = {'attack_detected': False, 'attack_type': None, 'confidence': 0.0}
        if self.protocol_model is None or not msg_id_window:
            return result
        if len(msg_id_window) < PROTOCOL_WINDOW_SIZE // 2:
            return result  # not enough messages yet for a reliable window

        try:
            feats = extract_window_features(np.array(msg_id_window))
            x = np.array([feats], dtype=np.float32)
            pred = int(self.protocol_model.predict(x)[0])
            proba_vec = self.protocol_model.predict_proba(x)[0]
            confidence = float(max(proba_vec))

            attack_type = ATTACK_TYPE_NAMES.get(pred)
            result['attack_detected'] = attack_type is not None
            result['attack_type'] = attack_type
            result['confidence'] = confidence
        except Exception as e:
            print(f"[ai_engine] error evaluating protocol layer: {e}")

        return result

    def _predict_ml(self, telemetry):
        result = {'attack_detected': False, 'attack_type': None,
                  'confidence': 0.0, 'is_anomaly': False}
        # Never classify the reader's all-zero startup placeholder.  Previously
        # a stored model could label that vector as an attack before SITL had
        # delivered even one real message.
        if not self.is_ready() or not telemetry.get('timestamp'):
            return result

        try:
            row = [telemetry.get(f, 0.0) for f in self.features]
            x = np.array([row], dtype=np.float32)
            pred = self.model.predict(x)[0]
            proba_vec = self.model.predict_proba(x)[0] if hasattr(self.model, 'predict_proba') else None
            confidence = float(max(proba_vec)) if proba_vec is not None else 1.0

            if self.is_multiclass:
                attack_type = ATTACK_TYPE_NAMES.get(int(pred))
            else:
                attack_type = 'unclassified' if pred else None

            # A single RF vote is not an alert.  This debounce removes the
            # dashboard's startup/one-packet false positives while preserving
            # sustained attacks.
            confident_attack = attack_type is not None and confidence >= self.ML_CONFIDENCE_THRESHOLD
            if confident_attack and attack_type == self._ml_attack_candidate:
                self._ml_attack_streak += 1
            elif confident_attack:
                self._ml_attack_candidate, self._ml_attack_streak = attack_type, 1
            else:
                self._ml_attack_candidate, self._ml_attack_streak = None, 0
            result['attack_detected'] = confident_attack and self._ml_attack_streak >= self.ML_CONSECUTIVE_HITS
            result['attack_type'] = attack_type
            result['confidence'] = confidence

            # Layer 2: if the RF says "normal" but IsolationForest sees a
            # statistical outlier, flag it as an anomaly rather than letting it pass.
            if not result['attack_detected'] and self.anomaly_model is not None:
                is_outlier = self.anomaly_model.predict(x)[0] == -1
                if is_outlier:
                    result['is_anomaly'] = True
        except Exception as e:
            print(f"[ai_engine] prediction error: {e}")

        return result

    ML_CONFIDENCE_THRESHOLD = 0.80
    ML_CONSECUTIVE_HITS = 3
    PROTOCOL_CONFIDENCE_THRESHOLD = 0.75

    def _combine(self, ml, rule, protocol):
        # Priority 1: ML (IMU/GPS telemetry) confident about a known attack type
        if ml['attack_detected'] and ml['attack_type'] not in (None, 'unclassified'):
            return {
                'attack_detected': True,
                'attack_type': ml['attack_type'],
                'attack_type_ar': ATTACK_TYPE_LABELS_AR.get(ml['attack_type'], ml['attack_type']),
                'confidence': ml['confidence'],
                'source': 'ml',
                'reason': f"Random Forest (telemetry) classified with {ml['confidence']*100:.0f}% confidence",
            }

        # Priority 2: protocol layer (message ID sequence) confident enough
        if (protocol['attack_detected'] and protocol['attack_type'] not in (None, 'unclassified')
                and protocol['confidence'] >= self.PROTOCOL_CONFIDENCE_THRESHOLD):
            return {
                'attack_detected': True,
                'attack_type': protocol['attack_type'],
                'attack_type_ar': ATTACK_TYPE_LABELS_AR.get(protocol['attack_type'], protocol['attack_type']),
                'confidence': protocol['confidence'],
                'source': 'protocol_ml',
                'reason': f"Protocol layer model (MAVLink ID sequence) classified with {protocol['confidence']*100:.0f}% confidence",
            }

        # Priority 3: rule engine matched a known signature
        if rule['rule_detected']:
            return {
                'attack_detected': True,
                'attack_type': rule['rule_attack_type'],
                'attack_type_ar': ATTACK_TYPE_LABELS_AR.get(rule['rule_attack_type'], rule['rule_attack_type']),
                'confidence': rule['rule_confidence'],
                'source': 'rule',
                'reason': rule['rule_reason'],
            }

        # Priority 4: legacy binary model flagged an attack without a known type
        if ml['attack_detected'] and ml['attack_type'] == 'unclassified':
            return {
                'attack_detected': True,
                'attack_type': 'unclassified',
                'attack_type_ar': 'هجوم غير مصنّف',
                'confidence': ml['confidence'],
                'source': 'ml',
                'reason': 'الموديل (Binary) اكتشف شذوذ لكنه غير مدرّب على تحديد النوع',
            }

        # Priority 5: anomaly-only - no rule or classification match, but statistically unusual
        if ml.get('is_anomaly'):
            return {
                'attack_detected': True,
                'attack_type': 'unclassified_anomaly',
                'attack_type_ar': ATTACK_TYPE_LABELS_AR['unclassified_anomaly'],
                'confidence': 0.5,
                'source': 'anomaly',
                'reason': 'IsolationForest رصد قراءات بعيدة إحصائياً عن نمط الطيران الطبيعي المسجّل',
            }

        return self._empty_result()
