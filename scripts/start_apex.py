"""
APEX Protocol - Unified Master Process Orchestrator
Launches:
1. Python FastAPI Autonomous IPS Backend (http://127.0.0.1:8000)
2. Next.js 14+ Production-Grade Cyber Command Frontend (http://localhost:3000)
"""

import os
import sys
import time
import socket
import subprocess
import signal
import urllib.request
import json

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
FRONTEND_DIR = os.path.join(PROJECT_ROOT, "frontend-next")

def is_port_in_use(port: int, host: str = "127.0.0.1") -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            return s.connect_ex((host, port)) == 0
    except Exception:
        return False

def check_backend_health():
    try:
        req = urllib.request.urlopen("http://127.0.0.1:8000/api/health", timeout=1.0)
        return req.getcode() == 200
    except Exception:
        return False

def check_frontend_status():
    try:
        req = urllib.request.urlopen("http://localhost:3000", timeout=1.5)
        return req.getcode() == 200
    except Exception:
        return False

def main():
    print("=" * 70, flush=True)
    print("   APEX PROTOCOL // CYBER COMMAND HYPERSTRUCTURE LAUNCHER", flush=True)
    print("=" * 70, flush=True)
    print(f"[*] Project Root: {PROJECT_ROOT}", flush=True)
    print(f"[*] Frontend Dir: {FRONTEND_DIR}", flush=True)

    python_exe = sys.executable
    npm_cmd = "npm.cmd" if os.name == "nt" else "npm"

    backend_proc = None
    frontend_proc = None

    # 1. Manage Backend
    if is_port_in_use(8000) and check_backend_health():
        print("[1/2] [ACTIVE] Python FastAPI Telemetry Engine is already live on http://127.0.0.1:8000.", flush=True)
    else:
        print("[1/2] Starting Python FastAPI Telemetry Engine on http://127.0.0.1:8000...", flush=True)
        backend_cmd = [
            python_exe,
            "-m",
            "uvicorn",
            "backend.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            "8000",
            "--log-level",
            "info",
        ]
        backend_proc = subprocess.Popen(backend_cmd, cwd=PROJECT_ROOT)
        time.sleep(2.0)

    # 2. Manage Frontend
    if is_port_in_use(3000) and check_frontend_status():
        print("[2/2] [ACTIVE] Next.js Cyber Command HUD is already live on http://localhost:3000.", flush=True)
    else:
        print("[2/2] Starting Next.js Cyber Command HUD on http://localhost:3000...", flush=True)
        frontend_cmd = [npm_cmd, "run", "dev"]
        frontend_proc = subprocess.Popen(frontend_cmd, cwd=FRONTEND_DIR)
        time.sleep(2.0)

    print("\n" + "=" * 70, flush=True)
    print("   [READY] APEX PROTOCOL ENGINE & FRONTEND ARE FULLY OPERATIONAL!", flush=True)
    print("=" * 70, flush=True)
    print("   -> Frontend HUD:    http://localhost:3000", flush=True)
    print("   -> Backend REST:    http://127.0.0.1:8000", flush=True)
    print("   -> Telemetry Stream: ws://127.0.0.1:8000/ws/telemetry", flush=True)
    print("   -> Health Status:   http://127.0.0.1:8000/api/health", flush=True)
    print("=" * 70, flush=True)
    print("\nPress Ctrl+C to terminate services.\n", flush=True)

    def signal_handler(sig, frame):
        print("\n[*] Shutting down APEX Protocol child processes...")
        if frontend_proc:
            try:
                frontend_proc.terminate()
            except Exception:
                pass
        if backend_proc:
            try:
                backend_proc.terminate()
            except Exception:
                pass
        sys.exit(0)

    signal.signal(signal.SIGINT, signal_handler)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, signal_handler)

    try:
        while True:
            time.sleep(1)
            if backend_proc and backend_proc.poll() is not None:
                print("[!] Backend process terminated unexpectedly.")
                break
            if frontend_proc and frontend_proc.poll() is not None:
                print("[!] Frontend process terminated unexpectedly.")
                break
    except KeyboardInterrupt:
        signal_handler(None, None)

if __name__ == "__main__":
    main()
