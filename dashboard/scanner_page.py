
import streamlit as st

from core.scanner import scan_directory
from core.baseline import create_baseline, load_baseline
from core.verifier import verify_integrity
from database.db import save_scan_result

from dashboard.overview import show_overview


def show_scanner_page():

    st.title("File Integrity Verification System")
    st.caption("Cryptographic file monitoring and tamper detection")

    st.subheader("Monitoring Configuration")

    directory = st.text_input(
        "Directory to monitor",
        value=r"D:\FIVS_Lab"
    )

    col1, col2 = st.columns(2)

    with col1:
        if st.button("Create Baseline", use_container_width=True):
            try:
                files, errors = scan_directory(directory)

                if errors:
                    st.warning(
                        f"{len(errors)} file(s) could not be scanned. "
                        "Resolve these errors before trusting the baseline."
                    )
                else:
                    create_baseline(directory, files)
                    st.success(
                        f"Baseline created successfully for {len(files)} files."
                    )

            except FileExistsError:
                st.error(
                    "A baseline already exists. Do not overwrite it "
                    "unless you intentionally want to establish a new trusted state."
                )
            except Exception as error:
                st.error(str(error))

    with col2:
        if st.button("Verify Integrity", use_container_width=True):
            try:
                result = verify_integrity(directory)

                save_scan_result(result)

                st.session_state["latest_result"] = result

                st.success("Integrity verification completed.")

            except FileNotFoundError:
                st.error("No baseline found. Create a baseline first.")
            except Exception as error:
                st.error(str(error))

    st.divider()

    try:
        baseline = load_baseline()

        st.subheader("Baseline Information")

        col1, col2, col3 = st.columns(3)

        col1.metric("Protected Files", len(baseline["files"]))
        col2.metric("Algorithm", baseline["algorithm"].upper())
        col3.metric("Baseline Version", baseline["version"])

        st.caption(f'Monitored directory: {baseline["root"]}')
        st.caption(f'Created: {baseline["created_at"]}')

    except FileNotFoundError:
        st.info("No baseline configured yet.")

    if "latest_result" in st.session_state:

        result = st.session_state["latest_result"]

        st.divider()

        show_overview(result["summary"])

        st.subheader("File Integrity Events")

        st.dataframe(
            result["results"],
            use_container_width=True,
            hide_index=True
        )
