# Tests

Run `python -m pytest -q`. Tests invoke the actual local Chainsaw engine and check
five rule positives, negatives, task near misses, public EVTX regressions, evidence
integrity, schema, SQLite and Streamlit. The genuine local benign test skips if its
private capture is absent. An explicit CDATA miss test documents a known limitation.
Installation verification remains in `scripts/check_environment.py`.
