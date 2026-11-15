# Model artifacts
Created by `python model_engine.py --train --dataset <csv>`: `model.joblib`, `meta.json` (feature schema, version, threshold,
measured metrics, normal-baseline stats). Until these exist the app reports `MODEL NOT TRAINED`. Artifacts are loaded with
joblib (pickle): only load files you produced yourself.
