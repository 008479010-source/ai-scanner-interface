"""
AI-Assisted Scanning Interface (Gradio web UI).

Companion to the Reconnaissance interface, for the Scanning phase.
Runs a light TCP connect scan on an APPROVED LAB TARGET ONLY and shows the results.

Run:
    pip install -r requirements.txt
    python app.py
then open the local URL it prints (e.g. http://127.0.0.1:7860).
"""
import gradio as gr
from scanner import scan, insights, is_lab_target

# Prefilled, approved lab host. Change this to your assigned lab target if different.
LAB_TARGET = "192.168.1.194"  # Metasploitable2 in the course Proxmox lab


def run_scan(target):
    target = (target or "").strip()
    if not is_lab_target(target):
        return [], (
            "⛔ **Refused.** This tool runs on **lab / private targets only** "
            "(192.168.x, 10.x, 172.16-31.x, or localhost). "
            "Do not scan systems you do not own or have written authorization to test."
        )
    results = scan(target)
    table = [[p, svc, banner or ""] for p, svc, banner in results]
    return table, insights(results)


with gr.Blocks(title="AI-Assisted Scanning Interface") as demo:
    gr.Markdown(
        "# \U0001F50E AI-Assisted Scanning Interface\n"
        "Runs a light TCP connect scan on an **approved lab target only** and lists open "
        "ports and detected services.\n\n"
        "> ⚠️ **Lab targets only.** Built for authorized, isolated lab hosts (e.g. the "
        "course Proxmox pool). Never scan systems you do not own or have explicit permission to test."
    )
    with gr.Row():
        target = gr.Textbox(value=LAB_TARGET, label="Target (lab host)", scale=4)
        btn = gr.Button("Run Scan", variant="primary", scale=1)
    table = gr.Dataframe(
        headers=["Port", "Service", "Banner / Detected"],
        label="Open Ports",
        wrap=True,
    )
    notes = gr.Markdown()
    btn.click(run_scan, inputs=target, outputs=[table, notes])

if __name__ == "__main__":
    demo.launch()
