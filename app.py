
import streamlit as st
import pandas as pd
from datetime import datetime, timezone
from html import escape

from core.baseline import create_baseline, load_baseline
from core.scanner import scan_directory
from core.monitor import start_monitoring
from core.verifier import verify_integrity
from core.signatures import sign_baseline, verify_baseline_signature
from database.db import (
    initialize_database,
    save_scan_result,
    get_scan_history,
    get_scan_events,
    get_realtime_events
)
st.set_page_config(
    page_title="FIVS | Security Command Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ---------------- CUSTOM DESIGN ----------------

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700;800&display=swap');

html, body, [class*="css"] {
    font-family: 'DM Sans', sans-serif;
}

.stApp {
    background: #0B1120;
    color: #E5EDF7;
}

header[data-testid="stHeader"] {
    background: transparent;
}

[data-testid="stSidebar"] {
    background: #101A2B;
    border-right: 1px solid #24344B;
}

[data-testid="stSidebar"] * {
    color: #DCE7F5;
}

.block-container {
    max-width: 1450px;
    padding-top: 2rem;
    padding-bottom: 3rem;
}

h1, h2, h3 {
    color: #F2F6FC !important;
}

p, label {
    color: #A9B9CD;
}

div.stButton > button {
    background: #1686D9;
    color: white;
    border: 1px solid #269DEB;
    border-radius: 9px;
    min-height: 44px;
    font-weight: 700;
    transition: 0.2s;
}

div.stButton > button:hover {
    background: #0875C5;
    border-color: #55C7FF;
    color: white;
}

div[data-testid="stTextInput"] input {
    background: #172438;
    color: #F2F6FC;
    border: 1px solid #344762;
    border-radius: 9px;
}

div[data-testid="stMetric"] {
    background: #142137;
    border: 1px solid #263B57;
    border-radius: 12px;
    padding: 17px;
}

div[data-testid="stMetricLabel"] {
    color: #A9B9CD;
}

div[data-testid="stMetricValue"] {
    color: #F2F6FC;
}

hr {
    border-color: #26364C;
}

div[data-testid="stDataFrame"] {
    border: 1px solid #263B57;
    border-radius: 10px;
}

#MainMenu, footer {
    visibility: hidden;
}

.status-card {
    background: #142137;
    border: 1px solid #263B57;
    border-radius: 12px;
    padding: 18px;
    min-height: 105px;
}

.status-label {
    color: #A9B9CD;
    font-size: 13px;
}

.status-value {
    color: #F2F6FC;
    font-size: 27px;
    font-weight: 800;
    margin-top: 8px;
}

.brand {
    font-size: 25px;
    font-weight: 800;
    color: #F2F6FC;
}

.eyebrow {
    color: #55C7FF;
    font-size: 12px;
    font-weight: 800;
    letter-spacing: 2px;
}

.panel {
    background: #142137;
    border: 1px solid #263B57;
    border-radius: 12px;
    padding: 20px;
}

.muted {
    color: #91A4BC;
    font-size: 13px;
}
</style>
""", unsafe_allow_html=True)


# ---------------- INITIALIZATION ----------------

initialize_database()

if "latest_result" not in st.session_state:
    st.session_state.latest_result = None

if "last_scan_time" not in st.session_state:
    st.session_state.last_scan_time = None


# ---------------- HELPER FUNCTIONS ----------------

def metric_card(label, value, color="#F2F6FC"):
    st.markdown(f"""
    <div class="status-card">
        <div class="status-label">{escape(str(label))}</div>
        <div class="status-value" style="color:{color}">
            {escape(str(value))}
        </div>
    </div>
    """, unsafe_allow_html=True)


def show_summary(summary):
    columns = st.columns(5)

    cards = [
        ("Total Files", summary["total"], "#55C7FF"),
        ("Unchanged", summary["unchanged"], "#35D39A"),
        ("Modified", summary["modified"], "#FF6878"),
        ("Added", summary["added"], "#FFB454"),
        ("Deleted", summary["deleted"], "#FF8D75")
    ]

    for column, (label, value, color) in zip(columns, cards):
        with column:
            metric_card(label, value, color)



def show_events(results):
    if not results:
        st.info("No file events available.")
        return

    df = pd.DataFrame(results)

    columns = [
        column for column in
        ["file", "status", "old_hash", "current_hash", "error"]
        if column in df.columns
    ]

    st.dataframe(
        df[columns],
        use_container_width=True,
        hide_index=True
    )



# ---------------- MONITORING STATE ----------------

MONITOR_ROOT = r"D:\FIVS_Lab"

if "monitor_observer" not in st.session_state:
    st.session_state.monitor_observer = None
# ---------------- SIDEBAR ----------------

with st.sidebar:
    st.markdown(
        '<div class="brand">🛡️ FIVS</div>',
        unsafe_allow_html=True
    )

    st.caption("FILE INTEGRITY VERIFICATION SYSTEM")

    st.divider()

    page = st.radio(
        "WORKSPACE",
        ["Overview", "Integrity Scanner", "Security Alerts", "Scan History"],
        label_visibility="visible"
    )

    st.divider()

    st.markdown("**SYSTEM STATUS**")

    observer = st.session_state.monitor_observer

    monitoring_active = (
        observer is not None and observer.is_alive()
    )

    if monitoring_active:
        st.success("Monitoring active")
    else:
        st.warning("Monitoring stopped")

    st.caption(f"Directory: {MONITOR_ROOT}")

    if not monitoring_active:

        if st.button(
            "▶ Start Monitoring",
            use_container_width=True,
            key="start_monitoring"
        ):
            try:
                observer = start_monitoring(MONITOR_ROOT)
                st.session_state.monitor_observer = observer
                st.rerun()

            except Exception as e:
                st.error(f"Could not start monitoring: {e}")

    else:

        if st.button(
            "■ Stop Monitoring",
            use_container_width=True,
            key="stop_monitoring"
        ):
            observer.stop()
            observer.join(timeout=5)

            if not observer.is_alive():
                st.session_state.monitor_observer = None
                st.rerun()
            else:
                st.error(
                    "Monitoring is still shutting down. Try again."
                )

    st.markdown(
        '<div class="muted">Cryptographic engine: SHA-256</div>',
        unsafe_allow_html=True
    )

    st.markdown(
        '<div class="muted">Database: SQLite</div>',
        unsafe_allow_html=True
    )

    st.divider()

    st.caption("FIVS | Security Monitoring Platform")
    st.caption("Local monitoring environment")


# ---------------- OVERVIEW ----------------

if page == "Overview":

    st.markdown(
        '<div class="eyebrow">SECURITY OPERATIONS CENTER</div>',
        unsafe_allow_html=True
    )

    st.title("Security Command Center")

    st.markdown(
        "Monitor file integrity, investigate changes and review security events."
    )

    st.divider()

    try:
        baseline = load_baseline()

        st.subheader("Protection Status")

        col1, col2, col3 = st.columns(3)

        with col1:
            metric_card("Protected Files", len(baseline["files"]), "#55C7FF")

        with col2:
            metric_card("Hash Algorithm", baseline["algorithm"].upper(), "#35D39A")

        with col3:
            metric_card("Baseline Version", baseline["version"], "#FFB454")

        st.markdown("")

        st.markdown('<div class="panel">', unsafe_allow_html=True)
        st.markdown("**MONITORED DIRECTORY**")
        st.code(baseline["root"], language=None)
        st.caption(f'Baseline created: {baseline["created_at"]}')
        st.markdown('</div>', unsafe_allow_html=True)

    except FileNotFoundError:
        st.warning("No baseline has been created. Open Integrity Scanner to begin.")

    st.markdown("")
    st.subheader("Latest Verification")

    result = st.session_state.latest_result

    if result:
        show_summary(result["summary"])
        st.markdown("")
        show_events(result["results"])
    else:
        st.info("No verification has been performed in this session yet.")

    st.markdown("")
    st.subheader("Recent Scan Activity")

    history = get_scan_history(limit=5)

    if history:
        st.dataframe(
            pd.DataFrame(history),
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("Scan history will appear here after your first verification.")


# ---------------- INTEGRITY SCANNER ----------------

elif page == "Integrity Scanner":

    st.markdown(
        '<div class="eyebrow">FILE MONITORING</div>',
        unsafe_allow_html=True
    )

    st.title("Integrity Scanner")

    st.markdown(
        "Create a trusted baseline or compare monitored files against it."
    )

    try:
        baseline = load_baseline()
        default_directory = baseline["root"]
    except FileNotFoundError:
        default_directory = r"D:\FIVS_Lab"

    directory = st.text_input(
        "MONITORED DIRECTORY",
        value=default_directory
    )

    col1, col2 = st.columns(2)

    with col1:
        create_clicked = st.button(
            "＋  Create Baseline",
            use_container_width=True
        )

    with col2:
        verify_clicked = st.button(
            "⟳  Verify Integrity",
            use_container_width=True
        )

    if create_clicked:
        try:
            files, errors = scan_directory(directory)

            if errors:
                st.error(
                    f"{len(errors)} scanning error(s). "
                    "Resolve them before creating a trusted baseline."
                )
                st.json(errors)
            else:
                create_baseline(directory, files)
                st.success(
                    f"Baseline created successfully. {len(files)} files protected."
                )

        except FileExistsError:
            st.error(
                "A baseline already exists. Refusing to overwrite it automatically."
            )
        except Exception as error:
            st.error(f"Baseline creation failed: {error}")

    if verify_clicked:
        try:
            result = verify_integrity(directory)

            scan_id = save_scan_result(result)

            st.session_state.latest_result = result
            st.session_state.last_scan_time = datetime.now(
                timezone.utc
            ).isoformat()

            st.success(f"Verification complete. Audit record ID: {scan_id}")

        except Exception as error:
            st.error(f"Verification failed: {error}")

    st.divider()

    result = st.session_state.latest_result

    if result:
        st.subheader("Verification Summary")
        show_summary(result["summary"])

        st.markdown("")
        st.subheader("File-Level Results")
        show_events(result["results"])



# ---------------- SECURITY ALERTS ----------------

elif page == "Security Alerts":

    st.markdown(
        '<div class="eyebrow">THREAT INVESTIGATION</div>',
        unsafe_allow_html=True
    )

    st.title("Security Alerts")

    st.markdown(
        "Investigate real-time filesystem activity and verified integrity changes."
    )

    # Refresh control
    col1, col2 = st.columns([4, 1])

    with col2:
        if st.button("Refresh Alerts", use_container_width=True):
            st.rerun()

    # ---------------- REAL-TIME EVENTS ----------------

    st.subheader("Real-Time File Activity")

    realtime_events = get_realtime_events(limit=100)

    if realtime_events:

        events_df = pd.DataFrame(realtime_events)

        # Event statistics
        total_events = len(events_df)
        modified_count = len(
            events_df[events_df["event_type"] == "MODIFIED"]
        )
        created_count = len(
            events_df[events_df["event_type"] == "CREATED"]
        )
        deleted_count = len(
            events_df[events_df["event_type"] == "DELETED"]
        )

        col1, col2, col3, col4 = st.columns(4)

        with col1:
            st.metric("Total Events", total_events)

        with col2:
            st.metric("Modified", modified_count)

        with col3:
            st.metric("Created", created_count)

        with col4:
            st.metric("Deleted", deleted_count)

        st.markdown("")

        # Event filtering
        event_types = ["ALL"] + sorted(
            events_df["event_type"].dropna().unique().tolist()
        )

        selected_event = st.selectbox(
            "Filter by event type",
            event_types
        )

        if selected_event != "ALL":
            events_df = events_df[
                events_df["event_type"] == selected_event
            ]

        st.dataframe(
            events_df,
            use_container_width=True,
            hide_index=True
        )

        st.caption(
            "These records represent filesystem activity detected by Watchdog. "
            "They are not, by themselves, proof of malicious tampering."
        )

    else:
        st.info(
            "No real-time events recorded yet. Start Watchdog monitoring "
            "and modify a file in the monitored directory."
        )

    st.divider()

    # ---------------- VERIFIED INTEGRITY ALERTS ----------------

    st.subheader("Integrity Verification Alerts")

    result = st.session_state.latest_result

    if result:

        alerts = [
            item for item in result["results"]
            if item["status"] in (
                "MODIFIED", "ADDED", "DELETED", "ERROR"
            )
        ]

        if alerts:

            st.error(
                f"{len(alerts)} integrity event(s) require review."
            )

            for item in alerts:

                status = item["status"]

                with st.container(border=True):

                    st.markdown(f"**{status}**")
                    st.write(f"File: `{item['file']}`")

                    if status == "MODIFIED":
                        st.caption(
                            "Current file fingerprint differs from baseline."
                        )

                    elif status == "ADDED":
                        st.caption(
                            "File was not present in the original baseline."
                        )

                    elif status == "DELETED":
                        st.caption(
                            "File from the original baseline is missing."
                        )

                    elif status == "ERROR":
                        st.caption(
                            item.get("error", "Scanning error")
                        )

        else:
            st.success("No integrity alerts detected.")

    else:
        st.info(
            "Run an integrity verification to populate integrity alerts."
        )



# ---------------- SCAN HISTORY ----------------

elif page == "Scan History":

    st.markdown(
        '<div class="eyebrow">AUDIT AND INVESTIGATION</div>',
        unsafe_allow_html=True
    )

    st.title("Scan History")

    st.markdown(
        "Historical record of integrity verification operations."
    )

    history = get_scan_history(limit=100)

    if history:

        df = pd.DataFrame(history)

        st.metric("Total Recorded Scans", len(history))

        st.subheader("Historical Scan Records")

        st.dataframe(
            df,
            use_container_width=True,
            hide_index=True
        )

        # CSV Export
        csv_data = df.to_csv(index=False).encode("utf-8")

        st.download_button(
            "Download Audit History CSV",
            data=csv_data,
            file_name="fivs_scan_history.csv",
            mime="text/csv"
        )

        st.divider()

        # Individual Scan Investigation
        st.subheader("Individual Scan Details")

        scan_lookup = {
            row["id"]: row for row in history
        }

        selected_scan_id = st.selectbox(
            "Select a scan to inspect",
            options=list(scan_lookup.keys()),
            format_func=lambda scan_id: (
                f"Scan #{scan_id} | "
                f"{scan_lookup[scan_id].get('scan_time', '')}"
            )
        )

        scan_events = get_scan_events(selected_scan_id)

        if scan_events:

            st.markdown(
                f"**File-level results for Scan #{selected_scan_id}**"
            )

            events_df = pd.DataFrame(scan_events)

            st.dataframe(
                events_df,
                use_container_width=True,
                hide_index=True
            )

        else:
            st.info(
                "No file-level results are available for this scan."
            )

    else:
        st.info("No scan records are available yet.")
