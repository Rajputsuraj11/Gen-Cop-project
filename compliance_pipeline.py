import os
from langgraph import StateGraph, START, END
from langchain_groq import ChatGroq
import fitz
from langdetect import detect
from typing import TypedDict, List, Dict

class ComplianceState(TypedDict):
    pdf_bytes: bytes
    pdf_text: str
    pages: List[str]
    pii_flags: List[Dict]
    confidential_flags: List[Dict]
    encoding_ok: bool
    language_ok: bool
    abusive_flags: List[Dict]
    report: Dict

llm = ChatGroq(model="llama3-8b-8192", api_key=os.getenv("GROQ_API_KEY"))

def extract_text(state: ComplianceState) -> Dict:
    pdf_bytes = state['pdf_bytes']
    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    pages = []
    full_text = ""
    for page in doc:
        text = page.get_text()
        pages.append(text)
        full_text += text + "\n"
    return {"pdf_text": full_text, "pages": pages}

def check_encoding(state: ComplianceState) -> Dict:
    text = state['pdf_text']
    try:
        text.encode('utf-8')
        ok = True
    except UnicodeEncodeError:
        ok = False
    return {"encoding_ok": ok}

def check_language(state: ComplianceState) -> Dict:
    text = state['pdf_text']
    try:
        lang = detect(text)
        ok = lang == 'en'
    except:
        ok = False
    return {"language_ok": ok}

def check_pii(state: ComplianceState) -> Dict:
    pages = state['pages']
    flags = []
    for i, page in enumerate(pages):
        prompt = f"Identify any PII (personal information like emails, phones, names, addresses) in the following text. If none, say 'None'.\n\nText: {page[:1000]}"  # limit text
        response = llm.invoke(prompt)
        content = response.content.strip()
        if content and content.lower() != 'none':
            flags.append({"page": i+1, "issues": content})
    return {"pii_flags": flags}

def check_confidential(state: ComplianceState) -> Dict:
    pages = state['pages']
    flags = []
    for i, page in enumerate(pages):
        prompt = f"Identify any confidential information (sensitive company details, IP, proprietary info) in the following text. If none, say 'None'.\n\nText: {page[:1000]}"
        response = llm.invoke(prompt)
        content = response.content.strip()
        if content and content.lower() != 'none':
            flags.append({"page": i+1, "issues": content})
    return {"confidential_flags": flags}

def check_abusive(state: ComplianceState) -> Dict:
    pages = state['pages']
    flags = []
    for i, page in enumerate(pages):
        prompt = f"Identify any abusive language or unlawful content in the following text. If none, say 'None'.\n\nText: {page[:1000]}"
        response = llm.invoke(prompt)
        content = response.content.strip()
        if content and content.lower() != 'none':
            flags.append({"page": i+1, "issues": content})
    return {"abusive_flags": flags}

def generate_report(state: ComplianceState) -> Dict:
    report = {
        "encoding_ok": state.get('encoding_ok', False),
        "language_ok": state.get('language_ok', False),
        "pii_flags": state.get('pii_flags', []),
        "confidential_flags": state.get('confidential_flags', []),
        "abusive_flags": state.get('abusive_flags', [])
    }
    return {"report": report}

graph = StateGraph(ComplianceState)
graph.add_node("extract_text", extract_text)
graph.add_node("check_encoding", check_encoding)
graph.add_node("check_language", check_language)
graph.add_node("check_pii", check_pii)
graph.add_node("check_confidential", check_confidential)
graph.add_node("check_abusive", check_abusive)
graph.add_node("generate_report", generate_report)

graph.add_edge(START, "extract_text")
graph.add_edge("extract_text", "check_encoding")
graph.add_edge("extract_text", "check_language")
graph.add_edge("extract_text", "check_pii")
graph.add_edge("extract_text", "check_confidential")
graph.add_edge("extract_text", "check_abusive")
graph.add_edge("check_encoding", "generate_report")
graph.add_edge("check_language", "generate_report")
graph.add_edge("check_pii", "generate_report")
graph.add_edge("check_confidential", "generate_report")
graph.add_edge("check_abusive", "generate_report")
graph.add_edge("generate_report", END)

app = graph.compile()

def process_pdf(uploaded_file, rules):
    pdf_bytes = uploaded_file.read()
    initial_state = {"pdf_bytes": pdf_bytes}
    result = app.invoke(initial_state)
    return result['report']