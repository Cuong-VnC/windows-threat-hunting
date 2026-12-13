from streamlit.testing.v1 import AppTest

from wth.core import ROOT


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
