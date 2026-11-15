# Datasets

NetSentinel ships **no benchmark data**. Synthetic data: `python -m datasets.generate_synthetic_data`.

Get benchmark datasets from their official sources and check their licences before use:
- CIC-IDS2017 (Canadian Institute for Cybersecurity, UNB) - the flow CSVs (MachineLearningCVE).
- UNSW-NB15 (UNSW Canberra Cyber) - the training/testing CSV partitions.

Column mapping is automatic via `data_engine.ALIASES` (CICIDS "Flow Duration" is read as microseconds, UNSW `dur` as seconds).
Inspect first: `python -c "import pandas as pd, data_engine as d; print(d.inspect_schema(pd.read_csv('file.csv')))"`.
Any label other than benign/normal becomes `malicious` unless you pass `label_map`. Missing features are median-imputed
*inside* the training pipeline (fit on the train split only). Benchmark results do not transfer automatically to your
network (dataset shift) - always re-evaluate on traffic from your own environment.
