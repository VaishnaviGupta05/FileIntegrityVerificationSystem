
import streamlit as st


def show_overview(summary):
    st.subheader("Security Overview")

    col1, col2, col3, col4, col5 = st.columns(5)

    col1.metric("Total Files", summary["total"])
    col2.metric("Unchanged", summary["unchanged"])
    col3.metric("Modified", summary["modified"])
    col4.metric("Added", summary["added"])
    col5.metric("Deleted", summary["deleted"])

    if summary["errors"]:
        st.warning(f'{summary["errors"]} file scanning error(s).')

    if summary["modified"] or summary["added"] or summary["deleted"]:
        st.error("Integrity changes detected. Review the file events below.")
    elif summary["errors"]:
        st.warning("Scan completed with errors. Review the affected files.")
    else:
        st.success("All scanned files match the baseline.")
