import streamlit as st
import os
from compliance_pipeline import process_pdf

st.title("PDF Compliance Checker")

# Default rules
default_rules = """
1. Check for PII: emails, phones, etc.
2. Check for confidential info: sensitive company details, IP.
3. Check encoding: UTF-8, language EN.
4. Check for abusive or unlawful content.
"""

rules = st.text_area("Compliance Rules", value=default_rules, height=200)

if st.button("Update Rules"):
    st.session_state['rules'] = rules
    st.success("Rules updated")

uploaded_file = st.file_uploader("Upload PDF", type="pdf")

if uploaded_file is not None:
    st.write("Processing PDF...")
    report = process_pdf(uploaded_file, rules)
    st.json(report)

    # Option to download report
    st.download_button("Download Report", data=str(report), file_name="compliance_report.json")