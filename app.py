
import streamlit as st
import json
from scanner import scan_file

st.set_page_config(
    page_title="ModelGuard",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ ModelGuard")
st.subheader("AI Model Security Scanner")
st.write(
    "Inspect supported model files before loading them. "
    "ModelGuard performs limited static checks and explains its findings."
)

st.info(
    "Prototype notice: A LOW result does not guarantee that a file is safe."
)

uploaded_file = st.file_uploader(
    "Upload an AI model file",
    type=["pkl", "pickle", "pt", "pth", "safetensors", "onnx"]
)

if uploaded_file is not None:
    st.write("**Filename:**", uploaded_file.name)
    st.write("**File size:**", f"{uploaded_file.size / 1024:.2f} KB")

    if st.button("🔍 Scan File"):
        file_bytes = uploaded_file.getvalue()

        with st.spinner("Inspecting file..."):
            report = scan_file(uploaded_file.name, file_bytes)

        st.divider()
        st.header("Scan Results")

        st.metric("Risk Level", report["risk_level"])
        st.write("**Format:**", report["format"])
        st.write("**Scan status:**", report["scan_status"])
        st.write("**SHA-256:**")
        st.code(report["sha256"])

        st.subheader("Findings")
        if report["findings"]:
            st.warning("Potential suspicious patterns or scan issues found.")
            st.json(report["findings"])
        else:
            st.write("No findings from the currently implemented rules.")

        st.subheader("Limitations")
        for item in report["limitations"]:
            st.write("- " + item)

        report_json = json.dumps(report, indent=4)

        st.download_button(
            "⬇️ Download JSON Report",
            data=report_json,
            file_name="modelguard_report.json",
            mime="application/json"
        )

st.divider()
st.caption("ModelGuard | Educational security prototype")
