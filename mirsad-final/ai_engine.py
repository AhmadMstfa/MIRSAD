"""Model loading and the merge of the four detection layers.

  Layer 1  RandomForest on IMU/GPS telemetry. Knows the attack types it was
           trained on (currently GPS spoofing and jamming). Trained only on
           features that don't depend on where or how a log was recorded;
           see derived_features.py.
  Layer 2  IsolationForest on the same features, trained on normal flight
           only. Flags readings that look unusual without naming them.
  Layer 3  Rule engine (rule_engine.py). Threshold and signature checks on
           raw fields the model never sees: RSSI, flight mode, parameters.
  Layer 4  RandomForest on MAVLink message-ID sequences. Sees attacks that
           leave telemetry untouched, but only when the traffic itself looks
           wrong.

When more than one layer fires, a named ML classification wins over a named
protocol classification, which wins over a rule hit, which wins over an
anomaly. An anomaly with no name is still reported, as "unclassified", rather
than being dropped.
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

try:
    from config import (
        PROTOCOL_MIN_WINDOW_MESSAGES, PROTOCOL_CONFIDENCE_THRESHOLD,
        PROTOCOL_CONSECUTIVE_HITS, PROTOCOL_MIN_TOP1_RATIO,
        PROTOCOL_MAX_ENTROPY, PROTOCOL_MAX_UNKNOWN_RATIO,
    )
except ImportError:
    PROTOCOL_MIN_WINDOW_MESSAGES = 40
    PROTOCOL_CONFIDENCE_THRESHOLD = 0.80
    PROTOCOL_CONSECUTIVE_HITS = 3
    PROTOCOL_MIN_TOP1_RATIO = 0.45
    PROTOCOL_MAX_ENTROPY = 2.0
    PROTOCOL_MAX_UNKNOWN_RATIO = 0.35

from rule_engine import RuleEngine
from derived_features import add_derived_features
from protocol_features import (
    extract_window_features, unknown_id_ratio, FEATURE_NAMES, WINDOW_SIZE,
)

# Must match the class numbering in train_mirsad_ai.py.
ATTACK_TYPE_NAMES = {
    0: None,                      # normal
    1: "gps_spoofing",
    2: "signal_jamming",
    3: "command_injection",
    4: "mavlink_flooding",
    5: "parameter_tampering",
}

# Layer 4 reads its own class numbers through this map. Older protocol models
# (including the pickle that shipped before December 2026) were trained with
# the GUIDE/HCRL heartbeat, ping and request flood captures filed under
# "signal_jamming", so their class 2 is really a MAVLink flood. Message-ID
# sequences can't see RF jamming at all (that is Layer 1 and the RSSI rule),
# so class 2 coming out of the protocol model is always reported as flooding.
PROTOCOL_CLASS_NAMES = {**ATTACK_TYPE_NAMES, 2: "mavlink_flooding"}

ATTACK_TYPE_LABELS = {
    "gps_spoofing": "GPS SPOOFING",
    "signal_jamming": "SIGNAL JAMMING",
    "command_injection": "COMMAND INJECTION",
    "parameter_tampering": "PARAMETER TAMPERING",
    "mavlink_flooding": "MAVLINK FLOODING",
    "unclassified": "UNCLASSIFIED",
    "unclassified_anomaly": "UNCLASSIFIED ANOMALY",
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
        self.last_protocol_status = 'no_model'

        self._ml_attack_candidate = None
        self._ml_attack_streak = 0
        self._protocol_candidate = None
        self._protocol_streak = 0

        self.last_prediction = self._empty_result()
        self._load(model_path)
        self._load_protocol(protocol_model_path)

    @staticmethod
    def _empty_result():
        return {
            'attack_detected': False,
            'attack_type': None,
            'attack_type_label': None,
            'confidence': 0.0,
            'source': None,          # 'ml' | 'protocol_ml' | 'rule' | 'anomaly'
            'reason': None,
        }

    # ------------------------------------------------------------------
    # Loading
    # ------------------------------------------------------------------
    def _load(self, model_path):
        if not joblib:
            print("[ai_engine] joblib is not installed, ML detection is off")
            return
        if not os.path.exists(model_path):
            print(f"[ai_engine] no model at {model_path}; running on rules only "
                  f"until you train one")
            return
        try:
            mtime = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(os.path.getmtime(model_path)))
            brain = joblib.load(model_path)
            self.model = brain['model']
            self.features = brain['features']
            self.anomaly_model = brain.get('anomaly_model')
            self.is_multiclass = len(getattr(self.model, 'classes_', [0, 1])) > 2
            mode = "multi-class" if self.is_multiclass else "binary"
            print(f"[ai_engine] layer 1 loaded ({mode}), trained {mtime}")
            print(f"[ai_engine] layer 1 classes: {list(getattr(self.model, 'classes_', []))}")
            print(f"[ai_engine] layer 2: "
                  f"{'loaded' if self.anomaly_model is not None else 'missing (retrain to add it)'}")
        except Exception as e:
            print(f"[ai_engine] could not load {model_path}: {e}")

    def _load_protocol(self, model_path):
        if not joblib or not os.path.exists(model_path):
            print(f"[ai_engine] no protocol model at {model_path}; layer 4 is off")
            return
        try:
            brain = joblib.load(model_path)
            self.protocol_model = brain['model']
            self.protocol_features = brain['features']
            self.last_protocol_status = 'idle'
            print(f"[ai_engine] layer 4 loaded, classes: "
                  f"{list(getattr(self.protocol_model, 'classes_', []))}")
        except Exception as e:
            print(f"[ai_engine] could not load {model_path}: {e}")

    def is_ready(self):
        return self.model is not None and self.features is not None

    def layer_status(self):
        """Per-layer state, for the console's layer panel."""
        return {
            'layer1': {'state': 'loaded' if self.is_ready() else 'missing',
                       'mode': 'multi-class' if self.is_multiclass else 'binary'},
            'layer2': {'state': 'loaded' if self.anomaly_model is not None else 'missing'},
            'layer3': {'state': 'active'},
            'layer4': {'state': self.last_protocol_status},
        }

    # ------------------------------------------------------------------
    # Prediction
    # ------------------------------------------------------------------
    def predict(self, telemetry: dict, msg_id_window=None) -> dict:
        ml_result = self._predict_ml(telemetry)
        rule_result = self.rule_engine.evaluate(telemetry)
        protocol_result = self._predict_protocol(msg_id_window)

        final = self._combine(ml_result, rule_result, protocol_result)
        self.last_prediction = final
        return final

    def _predict_protocol(self, msg_id_window):
        """Layer 4, with a sanity gate.

        The shipped model was trained on captures whose message mix is not the
        mix a live SITL stream produces, and on unfamiliar traffic it calls
        normal telemetry "jamming" at 0.9+ confidence. So a prediction only
        counts when the window also looks like a protocol-level flood, and
        when it has said the same thing for a few windows in a row.
        """
        result = {'attack_detected': False, 'attack_type': None,
                  'confidence': 0.0, 'status': 'idle'}

        def done(status, reset=True):
            self.last_protocol_status = status
            result['status'] = status
            if reset:
                self._protocol_candidate, self._protocol_streak = None, 0
            return result

        if self.protocol_model is None:
            return done('no_model')
        if not msg_id_window or len(msg_id_window) < PROTOCOL_MIN_WINDOW_MESSAGES:
            return done('warming_up')

        window = np.asarray(msg_id_window)
        try:
            feats = extract_window_features(window)
            x = np.array([feats], dtype=np.float32)
            pred = int(self.protocol_model.predict(x)[0])
            confidence = float(max(self.protocol_model.predict_proba(x)[0]))
        except Exception as e:
            print(f"[ai_engine] layer 4 evaluation failed: {e}")
            return done('error')

        attack_type = PROTOCOL_CLASS_NAMES.get(pred)
        if attack_type is None:
            return done('normal')

        values = dict(zip(FEATURE_NAMES, feats))
        flood_like = (values['top1_ratio'] >= PROTOCOL_MIN_TOP1_RATIO
                      or values['entropy'] <= PROTOCOL_MAX_ENTROPY)

        if unknown_id_ratio(window) > PROTOCOL_MAX_UNKNOWN_RATIO:
            return done('unfamiliar_traffic')
        if confidence < PROTOCOL_CONFIDENCE_THRESHOLD:
            return done('low_confidence')
        if not flood_like:
            return done('not_flood_like')

        if attack_type == self._protocol_candidate:
            self._protocol_streak += 1
        else:
            self._protocol_candidate, self._protocol_streak = attack_type, 1

        result['attack_type'] = attack_type
        result['confidence'] = confidence
        if self._protocol_streak < PROTOCOL_CONSECUTIVE_HITS:
            return done('confirming', reset=False)

        result['attack_detected'] = True
        self.last_protocol_status = 'alert'
        result['status'] = 'alert'
        return result

    def _predict_ml(self, telemetry):
        result = {'attack_detected': False, 'attack_type': None,
                  'confidence': 0.0, 'is_anomaly': False}
        # The reader hands out an all-zero placeholder until SITL sends
        # something; classifying that produced phantom attacks at startup.
        if not self.is_ready() or not telemetry.get('timestamp'):
            return result

        try:
            telemetry = add_derived_features(telemetry)
            row = [telemetry.get(f, 0.0) for f in self.features]
            x = np.array([row], dtype=np.float32)
            pred = self.model.predict(x)[0]
            proba_vec = self.model.predict_proba(x)[0] if hasattr(self.model, 'predict_proba') else None
            confidence = float(max(proba_vec)) if proba_vec is not None else 1.0

            if self.is_multiclass:
                attack_type = ATTACK_TYPE_NAMES.get(int(pred))
            else:
                attack_type = 'unclassified' if pred else None

            # One vote from the forest is not an alert.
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

            # Layer 2: the forest said normal, but the readings are still
            # outside anything seen in normal flight.
            if not result['attack_detected'] and self.anomaly_model is not None:
                if self.anomaly_model.predict(x)[0] == -1:
                    result['is_anomaly'] = True
        except Exception as e:
            print(f"[ai_engine] layer 1 evaluation failed: {e}")

        return result

    ML_CONFIDENCE_THRESHOLD = 0.80
    ML_CONSECUTIVE_HITS = 3

    def _combine(self, ml, rule, protocol):
        if ml['attack_detected'] and ml['attack_type'] not in (None, 'unclassified'):
            return {
                'attack_detected': True,
                'attack_type': ml['attack_type'],
                'attack_type_label': ATTACK_TYPE_LABELS.get(ml['attack_type'], ml['attack_type']),
                'confidence': ml['confidence'],
                'source': 'ml',
                'reason': (f"Telemetry model classified {ATTACK_TYPE_LABELS.get(ml['attack_type'], ml['attack_type']).lower()} "
                           f"at {ml['confidence'] * 100:.0f}% confidence"),
            }

        if protocol['attack_detected'] and protocol['attack_type'] not in (None, 'unclassified'):
            return {
                'attack_detected': True,
                'attack_type': protocol['attack_type'],
                'attack_type_label': ATTACK_TYPE_LABELS.get(protocol['attack_type'], protocol['attack_type']),
                'confidence': protocol['confidence'],
                'source': 'protocol_ml',
                'reason': (f"Protocol model detected a message-sequence flood "
                           f"at {protocol['confidence'] * 100:.0f}% confidence"),
            }

        if rule['rule_detected']:
            return {
                'attack_detected': True,
                'attack_type': rule['rule_attack_type'],
                'attack_type_label': ATTACK_TYPE_LABELS.get(rule['rule_attack_type'], rule['rule_attack_type']),
                'confidence': rule['rule_confidence'],
                'source': 'rule',
                'reason': rule['rule_reason'],
            }

        if ml['attack_detected'] and ml['attack_type'] == 'unclassified':
            return {
                'attack_detected': True,
                'attack_type': 'unclassified',
                'attack_type_label': ATTACK_TYPE_LABELS['unclassified'],
                'confidence': ml['confidence'],
                'source': 'ml',
                'reason': 'Telemetry model flagged an anomaly it has no class for',
            }

        if ml.get('is_anomaly'):
            return {
                'attack_detected': True,
                'attack_type': 'unclassified_anomaly',
                'attack_type_label': ATTACK_TYPE_LABELS['unclassified_anomaly'],
                'confidence': 0.5,
                'source': 'anomaly',
                'reason': 'Anomaly model flagged readings outside the normal flight envelope',
            }

        return self._empty_result()
