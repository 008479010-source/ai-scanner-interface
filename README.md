# AI-Assisted Scanning Interface

A simple AI-assisted web interface (Python + Gradio) that runs a **light TCP connect scan**
on an approved lab target and lists the open ports and detected services. It is the
companion to the Reconnaissance interface, built for the **Scanning** phase.

## ⚠️ Lab targets only

This tool is for **authorized, isolated lab hosts only** (for example, the course Proxmox
lab). The code refuses any target outside private/lab IP ranges
(`192.168.x`, `10.x`, `172.16–31.x`, and `localhost`).
**Never scan systems you do not own or have explicit written permission to test.**

## What it does

- **Target:** a lab host is pre-filled in the box (hard-coded default, editable to another lab host).
- **Scan:** a light **TCP connect** scan over ~40 common ports — safe flags only: no raw
  packets and no root/administrator privileges required.
- **Output:** a table of open ports, their service names, and a light banner where one is offered.
- **Automated insights:** a panel that flags common high-risk services found in the results.

## How to run

1. Install Python 3.9 or newer.
2. Install dependencies:
   ```
   pip install -r requirements.txt
   ```
3. Start the app:
   ```
   python app.py
   ```
4. Open the local URL it prints (e.g. `http://127.0.0.1:7860`).
5. The target is pre-filled with the lab host — click **Run Scan**.

## Files

| File | Purpose |
|------|---------|
| `app.py` | Gradio web interface |
| `scanner.py` | TCP connect-scan engine + automated insights |
| `requirements.txt` | Dependencies |

## Notes

- The default target is set to the course lab host; change `LAB_TARGET` in `app.py` if yours differs.
- Self-contained: **no third-party API keys required**.
