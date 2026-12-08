
import streamlit as st


def show_alerts(results):

    st.subheader("Security Alerts")

    alerts = [
        item for item in results
        if item["status"] in ("MODIFIED", "ADDED", "DELETED", "ERROR")
    ]

    if not alerts:
        st.success("No integrity alerts detected.")
        return

    for item in alerts:

        status = item["status"]

        if status == "MODIFIED":
            st.error(f'MODIFIED: {item["file"]}')

        elif status == "ADDED":
            st.warning(f'ADDED: {item["file"]}')

        elif status == "DELETED":
            st.error(f'DELETED: {item["file"]}')

        elif status == "ERROR":
            st.warning(
                f'ERROR: {item["file"]} — {item.get("error", "Unknown error")}'
            )
