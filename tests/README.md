# Tests

Run `python -m pytest -q` after bootstrap. The suite covers Chainsaw detections,
negative and near-miss controls, public EVTX, schema/evidence integrity, SQLite and
Streamlit. The private benign-control test skips if its capture is absent.

The CDATA test reproduces a known miss. It does not claim support for that XML form.
Use `scripts/check_environment.py` to check the installation separately.
