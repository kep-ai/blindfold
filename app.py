"""Blindfold UI. Run: streamlit run ui/app.py

Tabs: live audit log, phone-check verification popup, "Redact before you paste".
"""
from __future__ import annotations

import io
import sys
import tempfile
from pathlib import Path

import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ui import bridge  # noqa: E402
from ui.frames import (frames_root, latest_action, latest_complete_frame, latest_session,  # noqa: E402
                       list_frames, list_sessions, live_header)  # noqa: E402
from ui.audit_tail import DEFAULT_AUDIT, format_row, read_new_events  # noqa: E402
from ui.redact_tab import mask_text  # noqa: E402
from ui.chat_commands import PRESETS, build_command, classify_line  # noqa: E402
from ui.chat_runner import Runner  # noqa: E402

st.set_page_config(page_title="Blindfold", layout="wide")
st.title("Blindfold")
st.caption("The cloud agent never sees a secret.")

# ---------------------------------------------------------------- verification popup


@st.fragment(run_every=1)
def verification_panel() -> None:
    pending = bridge.pending_requests()
    if not pending:
        st.info("No verification requests waiting.")
        return
    for req in pending:
        with st.container(border=True):
            st.subheader(f"Approve use of {req['label']}?")
            if req.get("hint"):
                st.write(f"Hint: {req['hint']}")
            st.markdown("Your code is:")
            st.markdown(f"# {req['display_code']}")
            st.caption("Enter this code on your phone keypad, or type it below (popup mode).")
            code = st.text_input("Type the code", key=f"code-{req['request_id']}", max_chars=8)
            if st.button("Submit", key=f"submit-{req['request_id']}"):
                bridge.submit_code(req["request_id"], code.strip())
                st.rerun(scope="fragment")


# ---------------------------------------------------------------- audit tail


@st.fragment(run_every=1)
def audit_panel() -> None:
    state = st.session_state
    events, state["audit_offset"] = read_new_events(DEFAULT_AUDIT, state.get("audit_offset", 0))
    state["audit_events"] = (state.get("audit_events", []) + events)[-500:]
    rows = [format_row(e) for e in reversed(state["audit_events"])]
    if not rows:
        st.info(f"Waiting for events in {DEFAULT_AUDIT.name}...")
    else:
        st.dataframe(rows, width="stretch", hide_index=True)


# ---------------------------------------------------------------- redact tab


def redact_panel() -> None:
    try:
        from redactor import create_redactor, detect_text
    except Exception as exc:
        st.warning(f"Redactor not available yet: {exc}")
        return
    mode = st.radio("Input", ["Paste text", "Upload screenshot"], horizontal=True)
    if mode == "Paste text":
        text = st.text_area("Text to redact", height=200)
        if text:
            masked, findings = mask_text(text, detect_text)
            st.subheader("Safe to paste")
            st.code(masked, language=None)
            st.write(f"{len(findings)} item(s) masked")
            if findings:
                st.dataframe(findings, hide_index=True)
        return
    upload = st.file_uploader("Screenshot", type=["png", "jpg", "jpeg"])
    if upload is None:
        return
    from PIL import Image

    from shared.types import Observation

    img = Image.open(upload).convert("RGB")
    buf = io.BytesIO()
    img.save(buf, "PNG")
    obs = Observation("ui", "upload://screenshot", "upload://", buf.getvalue(), "", [])
    with tempfile.TemporaryDirectory() as tmp:
        red = create_redactor(audit_log_path=Path(tmp) / "audit.jsonl").redact(obs)
    st.image(red.screenshot_png, caption="Redacted (faces blurred; text needs DOM, so use paste for text)")
    if red.findings:
        st.dataframe([{"entity": f.entity, "placeholder": f.placeholder, "source": f.source}
                      for f in red.findings], hide_index=True)
    st.caption(f"{red.latency_ms:.0f} ms")


# ---------------------------------------------------------------- what Gemini sees


def _frame_steps_panel() -> None:
    root = frames_root()
    sessions = list_sessions(root)
    if not sessions:
        st.info("No frames yet. Run the agent and every masked screenshot sent to Gemini will appear here.")
        return
    names = [p.name for p in sessions]
    choice = st.selectbox("Session", names, index=0,
                          format_func=lambda n: n[:8] + (" (latest)" if n == names[0] else ""),
                          key="frames_session")
    frames = list_frames(root / choice)
    if not frames:
        st.info("Waiting for the first complete frame...")
    for step, png, text in frames:
        with st.container(border=True):
            st.markdown(f"#### Step {step}")
            st.image(str(png))
            st.text_area("Masked page text", text, height=150, key=f"txt-{choice}-{step}",
                         disabled=True)


@st.fragment(run_every=2)
def frames_panel() -> None:
    _frame_steps_panel()


@st.fragment(run_every=1)
def live_panel() -> None:
    session = latest_session(frames_root())
    if session is None:
        st.info("No frames yet. Run the agent and the newest masked screenshot will appear here.")
        return
    frame = latest_complete_frame(session)
    if frame is None:
        st.info("Waiting for first frame…")
        return
    step, png, text = frame
    st.caption(f"Session {session.name[:8]}")
    st.markdown(f"## {live_header(step, latest_action(DEFAULT_AUDIT, session.name))}")
    st.image(str(png), width="stretch")
    st.text_area("Masked page text", text, height=200, disabled=True)


def frames_tab() -> None:
    live = st.toggle("Live", value=True, key="frames_live")
    if live:
        live_panel()
    else:
        frames_panel()


# ---------------------------------------------------------------- "Ask Blindfold" chat

_HIGHLIGHT = {"good": (st.success, "✅"), "bad": (st.error, "❌"), "blocked": (st.warning, "🛡️")}


@st.cache_resource
def _chat_runner() -> Runner:
    return Runner()  # one per server process: one run at a time, shared by all viewers


def _chat_start(kind: str, text: str | None = None) -> None:
    ss = st.session_state
    try:
        cmd = build_command(kind, text)
    except (ValueError, TypeError) as exc:
        ss.chat_error = f"Can't run that: {exc}"
        return
    label = PRESETS[kind] if text is None else text
    if _chat_runner().start(label, cmd):
        ss.chat_history.append({"role": "user", "text": label})
        ss.chat_error = ""
    else:
        ss.chat_error = "A run is already in progress; wait for it to finish."


def _chat_on_submit() -> None:
    _chat_start("book", st.session_state.get("chat_text") or "")


def _render_run(snap: dict, live: bool) -> None:
    lines = snap["lines"]
    if snap["running"]:
        st.markdown(f"**{snap['label']}** · running {snap['elapsed']:.0f}s…")
        if bridge.pending_requests():
            st.info("🔐 Verification pending: open the **Verification** tab and type the "
                    "2-digit code shown there.")
    else:
        rc = snap["returncode"]
        st.markdown(f"**{snap['label']}** · finished (exit code {rc})")
    for line in [ln for ln in lines if classify_line(ln)][-15:]:
        show, icon = _HIGHLIGHT[classify_line(line)]
        show(line.strip(), icon=icon)
    if live:
        with st.container(height=320):
            st.code("\n".join(lines[-120:]) or "(waiting for output…)", language=None)
    else:
        with st.expander(f"Full output ({len(lines)} lines)"):
            st.code("\n".join(lines[-400:]), language=None)


@st.fragment(run_every=1)
def _chat_live_output() -> None:
    ss = st.session_state
    snap = _chat_runner().snapshot()
    if snap["run_id"] == 0 or ss.get("chat_archived_run") == snap["run_id"]:
        return
    if snap["running"]:
        with st.chat_message("assistant"):
            _render_run(snap, live=True)
        return
    ss.chat_history.append({"role": "assistant", "run": snap})   # finished: archive, re-enable inputs
    ss.chat_archived_run = snap["run_id"]
    st.rerun()


def chat_tab() -> None:
    ss = st.session_state
    ss.setdefault("chat_history", [])
    ss.setdefault("chat_error", "")
    busy = _chat_runner().running()
    st.caption("Ask the agent to do something, or pick a demo. Typed text is only ever used as the "
               "agent's task prompt. One run at a time.")
    cols = st.columns(len(PRESETS))
    for col, (kind, label) in zip(cols, PRESETS.items()):
        col.button(label, key=f"chat_preset_{kind}", disabled=busy, on_click=_chat_start, args=(kind,),
                   width="stretch")
    if ss.chat_error:
        st.warning(ss.chat_error)
    for msg in ss.chat_history:
        with st.chat_message(msg["role"]):
            if "run" in msg:
                _render_run(msg["run"], live=False)
            else:
                st.markdown(msg["text"])
    _chat_live_output()
    st.chat_input("e.g. Book me a ticket to Pune and pay", key="chat_text", disabled=busy,
                  on_submit=_chat_on_submit)


tab_chat, tab_audit, tab_verify, tab_redact, tab_frames = st.tabs(
    ["Ask Blindfold", "Audit log", "Verification", "Redact before you paste", "What Gemini sees"])
with tab_chat:
    chat_tab()
with tab_audit:
    audit_panel()
with tab_verify:
    verification_panel()
with tab_redact:
    redact_panel()
with tab_frames:
    frames_tab()
