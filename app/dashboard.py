"""Local investigation dashboard. Logs are displayed as data, never executed."""

import json
import uuid
from pathlib import Path

import pandas as pd
import streamlit as st

from wth.core import LEVELS, ROOT, load_bundle, run_pipeline, task_summary

st.set_page_config(page_title="Windows Investigation Lab", page_icon="🔎", layout="wide")
st.markdown(
    """<style>
.stApp {background: #0e1625;}
[data-testid="stMetric"] {background:#18253b;padding:16px;border-radius:10px;}
[data-testid="stMetricLabel"] {color:#b8c7df;}
.block-container {padding-top:2rem;}
</style>""",
    unsafe_allow_html=True,
)
st.title("Windows Investigation Lab")
st.caption("Offline EVTX triage · Sigma detections · Evidence-linked UTC timelines")

with st.sidebar:
    st.header("Investigation workspace")
    runs_root = ROOT / "reports/runs"
    runs = sorted(
        [p for p in runs_root.iterdir() if p.is_dir() and (p / "manifest.json").exists()],
        reverse=True,
    )
    complete_runs = []
    for candidate in runs:
        try:
            state = json.loads((candidate / "manifest.json").read_text(encoding="utf-8"))
            if state.get("state") == "complete":
                complete_runs.append(candidate)
        except (OSError, ValueError):
            pass
    if not complete_runs:
        st.info("Create a run with the CLI or build the synthetic demo below.")
        if st.button("Build offline demo"):
            with st.spinner("Reading demo events and running the pinned Sigma rules..."):
                run_pipeline(ROOT / "data/samples/demo-events.json", synthetic=True)
            st.rerun()
        st.stop()
    selected = st.selectbox("Analysis run", complete_runs, format_func=lambda path: path.name)
    with st.expander("Analyze a local file"):
        st.caption(
            "Uploads stay on this computer. Use original EVTX or Windows-event JSON, up to 20 MiB."
        )
        upload = st.file_uploader("EVTX / JSON", type=["evtx", "json"])
        derived = st.checkbox("This is synthetic or altered test data", value=False)
        if st.button("Analyze file", disabled=upload is None):
            if upload.size > 20 * 1024 * 1024:
                st.error("Dashboard limit: 20 MiB. Use the CLI for files up to 100 MiB.")
            else:
                extension = Path(upload.name).suffix.lower()
                upload_path = ROOT / "data/raw/uploads" / (uuid.uuid4().hex + extension)
                upload_path.parent.mkdir(parents=True, exist_ok=True)
                upload_path.write_bytes(upload.getvalue())
                try:
                    with st.spinner("Analyzing locally..."):
                        run_pipeline(upload_path, synthetic=derived)
                    st.rerun()
                except Exception as error:
                    st.error(str(error))

try:
    manifest, events, alerts = load_bundle(selected)
except Exception as error:
    st.error(f"Cannot load a verified completed run: {error}")
    st.stop()

if manifest["synthetic"]:
    st.info(
        "SYNTHETIC DEMO / TEST DATA — fixtures are not real incidents or accuracy measurements."
    )
else:
    st.info("SOURCE EVIDENCE — a detection is a lead for review, not a confirmed attack.")

with st.sidebar:
    hosts = st.multiselect("Host", sorted({event["host"] for event in events}))
    event_ids = st.multiselect("Event ID", sorted({event["event_id"] for event in events}))
    users = st.multiselect("Account", sorted({event["user"] for event in events if event["user"]}))
    levels = st.multiselect("Alert severity", LEVELS)
    date_range = st.date_input(
        "UTC date range",
        value=(
            pd.Timestamp(events[0]["timestamp"]).date(),
            pd.Timestamp(events[-1]["timestamp"]).date(),
        ),
    )
    text_filter = st.text_input(
        "Search event content", placeholder="Account, task name, evidence ID..."
    )


def matches(event):
    day = pd.Timestamp(event["timestamp"]).date()
    allowed_day = (
        not isinstance(date_range, (tuple, list))
        or len(date_range) != 2
        or date_range[0] <= day <= date_range[1]
    )
    return (
        (not hosts or event["host"] in hosts)
        and (not event_ids or event["event_id"] in event_ids)
        and (not users or event["user"] in users)
        and allowed_day
        and (
            not text_filter
            or text_filter.casefold() in json.dumps(event, ensure_ascii=False).casefold()
        )
    )


filtered_events = [event for event in events if matches(event)]
visible_ids = {event["evidence_id"] for event in filtered_events}
filtered_alerts = [
    alert
    for alert in alerts
    if set(alert["evidence_ids"]) & visible_ids and (not levels or alert["level"] in levels)
]
columns = st.columns(4)
columns[0].metric("Visible events", len(filtered_events))
columns[1].metric("Alerts for review", len(filtered_alerts))
columns[2].metric("Hosts", len({event["host"] for event in filtered_events}))
columns[3].metric(
    "High / critical", sum(alert["level"] in {"high", "critical"} for alert in filtered_alerts)
)

alert_tab, timeline_tab, evidence_tab, export_tab = st.tabs(
    ["Alerts", "UTC timeline", "Evidence", "Export & provenance"]
)
with alert_tab:
    st.subheader("Detection leads")
    if not filtered_alerts:
        st.success(
            "No alerts match the current filters. "
            "This does not establish that the source is benign."
        )
    else:
        st.dataframe(
            pd.DataFrame(filtered_alerts)[
                ["timestamp", "level", "rule_title", "host", "user", "event_id", "disposition"]
            ],
            hide_index=True,
            width="stretch",
        )
        choice = st.selectbox(
            "Inspect an alert",
            filtered_alerts,
            format_func=lambda a: f"{a['level'].upper()} · {a['rule_title']} · {a['alert_id']}",
        )
        st.write("ATT&CK tags are investigation context, not proof of technique execution.")
        st.json(
            {
                key: choice[key]
                for key in ("alert_id", "rule_id", "attack_techniques", "evidence_ids", "iocs")
            }
        )
with timeline_tab:
    st.subheader("Chronology of available records")
    st.caption(
        "All times UTC; ordering does not prove causation. "
        "Original fractional seconds are retained."
    )
    if filtered_events:
        frame = pd.DataFrame(filtered_events)
        st.dataframe(
            frame[["timestamp", "event_id", "record_id", "host", "user", "evidence_id"]],
            hide_index=True,
            width="stretch",
        )
        chart = frame.assign(
            minute=pd.to_datetime(frame["timestamp"], utc=True, format="ISO8601")
            .dt.floor("min")
            .dt.strftime("%Y-%m-%d %H:%M UTC")
        )
        st.bar_chart(chart.groupby(["minute", "event_id"]).size().unstack(fill_value=0))
    else:
        st.write("No events match the current filters.")
with evidence_tab:
    st.subheader("Source evidence")
    if filtered_events:
        evidence = st.selectbox(
            "Select a source record",
            filtered_events,
            format_func=lambda e: (
                f"{e['event_id']} / {e['record_id']} · {e['host']} · {e['evidence_id']}"
            ),
        )
        st.json(
            {
                key: evidence[key]
                for key in (
                    "evidence_id",
                    "source_sha256",
                    "timestamp",
                    "host",
                    "user",
                    "logon_id",
                    "event_id",
                    "record_id",
                )
            }
        )
        task_content = evidence["data"].get("TaskContent")
        if task_content:
            try:
                st.write("Parsed task definition — configuration does not prove execution.")
                st.json(task_summary(task_content))
            except ValueError as error:
                st.warning(str(error))
        st.code(json.dumps(evidence["raw"], indent=2, ensure_ascii=False), language="json")
with export_tab:
    st.subheader("Reviewable handoff")
    st.caption("JSON and CSV export the full run. Sidebar filters only affect the on-screen view.")
    st.download_button(
        "Download alerts.json (Project 2)",
        (selected / "alerts.json").read_bytes(),
        "alerts.json",
        "application/json",
    )
    st.download_button(
        "Download timeline.csv",
        (selected / "timeline.csv").read_bytes(),
        "timeline.csv",
        "text/csv",
    )
    st.download_button(
        "Download alerts.csv", (selected / "alerts.csv").read_bytes(), "alerts.csv", "text/csv"
    )
    st.json(
        {
            key: manifest[key]
            for key in (
                "run_id",
                "created_at",
                "state",
                "synthetic",
                "event_count",
                "alert_count",
                "sources",
                "tool",
                "rule_sha256",
                "mapping_sha256",
            )
        }
    )
    st.caption(
        "All queries and processing stay local. "
        "Event commands, URLs and script text are never executed."
    )
