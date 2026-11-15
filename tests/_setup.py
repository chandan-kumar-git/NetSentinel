"""Shared test fixtures: temp DB, temp model dir, one small model trained on SYNTHETIC data (cached)."""
import sys, tempfile, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from config import settings

TMP = tempfile.mkdtemp(prefix="ns_test_")
settings.db_path = TMP + "/t.db"; settings.model_dir = TMP + "/models"; settings.hmac_keys = ""
import database; database.init_db()
import threat_intel; threat_intel.seed_defaults()
_model = None


def trained_model():
    global _model
    if _model is None:
        import data_engine, model_engine
        model_engine.train(data_engine.generate_synthetic(1800, 3), seed=3, profile="synthetic")
        _model = model_engine.ModelEngine(profile="synthetic")
    return _model


def pipeline():
    from inspection_core import Pipeline
    return Pipeline(trained_model())


def flow_of_class(label, n=0, seed=11):
    import data_engine as de
    df = de.generate_synthetic(500, seed, {**de.DEFAULT_MIX, "exfiltration": 0.1}); r = df[df.label == label].iloc[n]
    return {k: float(r[k]) for k in de.FEATURES}
