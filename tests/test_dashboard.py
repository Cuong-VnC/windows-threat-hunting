from streamlit.testing.v1 import AppTest

from wth.core import ROOT


def test_dashboard_starts_without_a_run_directory(tmp_path, monkeypatch):
    monkeypatch.setattr("wth.core.ROOT", tmp_path)
    app = AppTest.from_file(str(ROOT / "app/dashboard.py"), default_timeout=40).run()
    assert not app.exception
    assert (tmp_path / "reports/runs").is_dir()
    assert any(button.label == "Build offline demo" for button in app.button)


def test_dashboard_loads_filters_and_evidence_without_exceptions():
    app = AppTest.from_file(str(ROOT / "app/dashboard.py"), default_timeout=40).run()
    assert not app.exception
    assert app.title[0].value == "Windows Investigation Lab"
    assert any(metric.label == "Visible events" for metric in app.metric)
    if len(app.multiselect):
        account_filter = next(element for element in app.multiselect if element.label == "Account")
        if account_filter.options:
            account_filter.set_value([account_filter.options[0]]).run()
            assert not app.exception
