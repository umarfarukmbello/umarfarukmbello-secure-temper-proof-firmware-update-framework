import time  # <--- CRITICAL: Must be at top
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext
import asyncio
import os
import shutil
import threading
from datetime import datetime

# Import your actual security modules
from src.crypto_utils import CryptoUtils
from src.server.update_server import UpdateServer
from src.client.firmware_client import FirmwareClient

class InteractiveDashboard:
    def __init__(self, root):
        self.root = root
        self.root.title("Secure Firmware Update - Command & Control Center")
        self.root.geometry("1100x750")
        self.root.configure(bg="#121212")

        # --- GLOBAL STATE ---
        self.selected_file_path = None
        self.current_package_metadata = None
        self.server = None
        self.client = None
        self.device_id = "device_alpha_01"

        # --- STYLES ---
        self.style_bg = "#121212"
        self.style_fg = "#00ff00" # Hacker Green
        self.style_btn = "#1f1f1f"
        self.style_entry = "#333333"

        # --- LAYOUT ---
        self.create_header()
        
        # Main Container
        main_frame = tk.Frame(root, bg=self.style_bg)
        main_frame.pack(fill="both", expand=True, padx=20, pady=10)

        # Left Column: SERVER OPERATIONS
        left_frame = tk.LabelFrame(main_frame, text=" SERVER OPERATIONS (Sender) ", 
                                  font=("Consolas", 12, "bold"), bg=self.style_bg, fg="cyan", bd=2)
        left_frame.pack(side="left", fill="both", expand=True, padx=10)
        self.build_server_ui(left_frame)

        # Right Column: CLIENT OPERATIONS
        right_frame = tk.LabelFrame(main_frame, text=" DEVICE SIMULATOR (Receiver) ", 
                                   font=("Consolas", 12, "bold"), bg=self.style_bg, fg="orange", bd=2)
        right_frame.pack(side="right", fill="both", expand=True, padx=10)
        self.build_client_ui(right_frame)

        # Bottom: LOGS
        self.create_log_area(root)

        # Initialize System in Background
        self.log("System Initializing...", "INFO")
        threading.Thread(target=self.init_system, daemon=True).start()

    def create_header(self):
        header = tk.Frame(self.root, bg="#000000", pady=10)
        header.pack(fill="x")
        tk.Label(header, text="SECURE FIRMWARE UPDATE FRAMEWORK", font=("Consolas", 18, "bold"), 
                 bg="#000000", fg="#00ff00").pack()
        tk.Label(header, text="Interactive Control Panel", font=("Arial", 10), 
                 bg="#000000", fg="#888888").pack()

    def build_server_ui(self, parent):
        # Version Input
        tk.Label(parent, text="Firmware Version:", bg=self.style_bg, fg="white", anchor="w").pack(fill="x", padx=10, pady=(15,0))
        self.version_entry = tk.Entry(parent, bg=self.style_entry, fg="white", insertbackground="white")
        self.version_entry.insert(0, "1.0.0")
        self.version_entry.pack(fill="x", padx=10, pady=5)

        # File Selection
        tk.Label(parent, text="Select Firmware File (.bin):", bg=self.style_bg, fg="white", anchor="w").pack(fill="x", padx=10, pady=(10,0))
        
        file_frame = tk.Frame(parent, bg=self.style_bg)
        file_frame.pack(fill="x", padx=10, pady=5)
        
        self.file_label = tk.Label(file_frame, text="No file chosen", bg="#222", fg="#888", width=30, anchor="w", relief="sunken")
        self.file_label.pack(side="left", fill="x", expand=True)
        
        tk.Button(file_frame, text="Browse...", command=self.browse_file, bg="#444", fg="white").pack(side="right", padx=(5,0))

        # Action Buttons
        tk.Label(parent, text="Actions:", bg=self.style_bg, fg="white", anchor="w").pack(fill="x", padx=10, pady=(20,0))
        
        self.btn_upload = tk.Button(parent, text="🔒 ENCRYPT & PUBLISH", command=self.on_upload, 
                  bg="#006600", fg="white", font=("bold"), pady=10, state="disabled")
        self.btn_upload.pack(fill="x", padx=10, pady=5)

        self.btn_tamper = tk.Button(parent, text="💀 SIMULATE TAMPER ATTACK", command=self.on_tamper, 
                  bg="#660000", fg="white", font=("bold"), pady=10, state="disabled")
        self.btn_tamper.pack(fill="x", padx=10, pady=5)
        tk.Label(parent, text="(Corrupts file to test integrity check)", bg=self.style_bg, fg="#666").pack()

    def build_client_ui(self, parent):
        # Device Status
        self.lbl_status = tk.Label(parent, text="STATUS: OFFLINE", font=("Consolas", 14, "bold"), bg=self.style_bg, fg="#555")
        self.lbl_status.pack(pady=20)

        # Info Grid
        info_frame = tk.Frame(parent, bg=self.style_bg)
        info_frame.pack(fill="x", padx=20)
        
        tk.Label(info_frame, text="Device ID:", bg=self.style_bg, fg="#888").grid(row=0, column=0, sticky="w")
        tk.Label(info_frame, text=self.device_id, bg=self.style_bg, fg="white").grid(row=0, column=1, sticky="w")
        
        tk.Label(info_frame, text="Current Ver:", bg=self.style_bg, fg="#888").grid(row=1, column=0, sticky="w")
        self.lbl_current_ver = tk.Label(info_frame, text="0.9.0", bg=self.style_bg, fg="white")
        self.lbl_current_ver.grid(row=1, column=1, sticky="w")

        # Update Button
        tk.Label(parent, text="Device Controls:", bg=self.style_bg, fg="white", anchor="w").pack(fill="x", padx=10, pady=(40,0))
        
        self.btn_update = tk.Button(parent, text="⬇ CHECK & INSTALL UPDATE", command=self.on_client_update, 
                  bg="#004488", fg="white", font=("bold"), pady=10, state="disabled")
        self.btn_update.pack(fill="x", padx=10, pady=5)

    def create_log_area(self, root):
        log_frame = tk.Frame(root, bg=self.style_bg)
        log_frame.pack(fill="both", expand=True, padx=20, pady=10)
        
        tk.Label(log_frame, text="SYSTEM LOGS", bg=self.style_bg, fg="#666", anchor="w").pack(fill="x")
        
        self.console = scrolledtext.ScrolledText(log_frame, height=10, bg="black", fg="#ccc", font=("Consolas", 9))
        self.console.pack(fill="both", expand=True)
        
        # Tags
        self.console.tag_config("INFO", foreground="#ccc")
        self.console.tag_config("SUCCESS", foreground="#00ff00")
        self.console.tag_config("ERROR", foreground="#ff4444")
        self.console.tag_config("WARN", foreground="#ffaa00")

    # --- LOGIC & ACTIONS ---

    def log(self, message, level="INFO"):
        timestamp = datetime.now().strftime("%H:%M:%S")
        msg = f"[{timestamp}] {message}\n"
        self.console.insert(tk.END, msg, level)
        self.console.see(tk.END)

    def init_system(self):
        """Initializes the cryptographic backend"""
        try:
            # Cleanup old folders
            for p in ["server_keys", "packages", "client_storage", "client_backups"]:
                if os.path.exists(p): shutil.rmtree(p)

            # Setup Server
            config = {'key_storage_path': 'server_keys', 'log_path': 'server_logs', 'cert_path': 'server_certs', 'server_id': 'gui_server'}
            self.server = UpdateServer(config=config)
            
            # Run async init in sync wrapper
            asyncio.run(self.server.start())
            
            # Setup Device Keys
            crypto = CryptoUtils()
            priv, pub = crypto.generate_rsa_key_pair()
            pub_pem = crypto.serialize_public_key(pub).decode()
            
            # Register Device
            asyncio.run(self.server.register_device(self.device_id, pub_pem, {"model": "GUI-Sim"}))
            
            # Setup Client
            client_conf = {'storage_path': 'client_storage', 'backup_path': 'client_backups', 'current_version': '0.9.0'}
            self.client = FirmwareClient(self.device_id, "http://mock", config=client_conf)
            asyncio.run(self.client.initialize())

            self.root.after(0, lambda: self.lbl_status.config(text="STATUS: ONLINE", fg="#00ff00"))
            self.log("Server & PKI Infrastructure Ready.", "SUCCESS")
            self.root.after(0, lambda: self.btn_upload.config(state="normal"))

        except Exception as e:
            self.log(f"Initialization Failed: {str(e)}", "ERROR")

    def browse_file(self):
        path = filedialog.askopenfilename(filetypes=[("Binary Files", "*.bin"), ("All Files", "*.*")])
        if path:
            self.selected_file_path = path
            self.file_label.config(text=os.path.basename(path), fg="white")
            self.log(f"File selected: {os.path.basename(path)}")

    def on_upload(self):
        if not self.selected_file_path:
            messagebox.showwarning("Input Error", "Please select a firmware file first.")
            return
        
        version = self.version_entry.get()
        threading.Thread(target=self.run_upload_process, args=(version,), daemon=True).start()

    def run_upload_process(self, version):
        try:
            self.log("Starting Secure Packaging Process...", "INFO")
            
            # Create a local copy to act as the 'uploaded' file
            temp_file = "temp_firmware.bin"
            shutil.copy(self.selected_file_path, temp_file)

            # Run Async Server Logic
            pkg_result = asyncio.run(self.server.create_update_package(
                firmware_file=temp_file,
                version=version,
                target_devices=[self.device_id]
            ))

            self.current_package_metadata = pkg_result
            self.log(f"Firmware Encrypted (AES-256).", "SUCCESS")
            self.log(f"Manifest Signed (RSA-PSS).", "SUCCESS")
            self.log(f"Package Published: {pkg_result['package_id']}", "INFO")

            # Enable Client Controls
            self.root.after(0, lambda: self.btn_update.config(state="normal", bg="#008800"))
            self.root.after(0, lambda: self.btn_tamper.config(state="normal"))

        except Exception as e:
            self.log(f"Upload Failed: {str(e)}", "ERROR")

    def on_tamper(self):
        """Corrupts the encrypted file to simulate a Man-in-the-Middle attack"""
        if not self.current_package_metadata: return
        
        target_path = self.current_package_metadata['file_path']
        
        # FIX: Check if path is a directory (it usually is for our packages)
        if os.path.isdir(target_path):
            # Look for the actual file inside the directory (skipping metadata.json)
            try:
                files = os.listdir(target_path)
                for f in files:
                    if f != "metadata.json":
                        target_path = os.path.join(target_path, f)
                        break
            except Exception as e:
                self.log(f"Could not find file in package: {e}", "ERROR")
                return

        try:
            with open(target_path, "rb+") as f:
                f.seek(0)
                f.write(b"HACKED_DATA_INJECTION") # Overwrite header
            self.log(f"⚠️ ATTACK SIMULATED: Corrupted {os.path.basename(target_path)}!", "WARN")
            self.log("The integrity check SHOULD fail on the device.", "WARN")
        except Exception as e:
            self.log(f"Tamper failed: {e}", "ERROR")

    def on_client_update(self):
        threading.Thread(target=self.run_client_update, daemon=True).start()

    def run_client_update(self):
        if not self.current_package_metadata: return
        
        try:
            self.log("Device: Checking for updates...", "INFO")
            self.root.after(0, lambda: self.lbl_status.config(text="STATUS: UPDATING...", fg="yellow"))

            # Simulate Network Transport (Mocking the download logic)
            self.client.update_available = True
            self.client.update_metadata = {
                'package_id': self.current_package_metadata['package_id'],
                'version': self.current_package_metadata['version'],
                'package_path': self.current_package_metadata['file_path'],
                'metadata': self.current_package_metadata
            }

            # Hack download to return local path
            async def mock_download(pid=None, url=None):
                time.sleep(1) 
                return self.current_package_metadata['file_path']
            self.client._download_package = mock_download

            # 1. Download & Verify
            self.log("Device: Downloading package...", "INFO")
            result = asyncio.run(self.client.download_update())
            
            # Check verification manually (since we mocked the download)
            verifier_result = asyncio.run(self.client.verifier.verify_package(self.current_package_metadata['file_path']))

            if verifier_result['overall_valid']:
                self.log("✅ Device: Signature Verified. Integrity OK.", "SUCCESS")
                
                # 2. Install
                self.log("Device: Installing...", "INFO")
                asyncio.run(self.client.install_update())
                
                new_ver = self.client.current_version
                self.log(f"🚀 SUCCESS: Device updated to v{new_ver}", "SUCCESS")
                self.root.after(0, lambda: self.lbl_current_ver.config(text=new_ver))
                self.root.after(0, lambda: self.lbl_status.config(text="STATUS: ONLINE", fg="#00ff00"))
            else:
                self.log("⛔ FATAL: Verification Failed!", "ERROR")
                self.log(f"Reason: {verifier_result.get('error', 'Signature Mismatch')}", "ERROR")
                self.log("Device rejected the malicious update.", "SUCCESS")
                self.root.after(0, lambda: self.lbl_status.config(text="STATUS: ALERT", fg="red"))

        except Exception as e:
            self.log(f"Update Process Error: {str(e)}", "ERROR")
            self.root.after(0, lambda: self.lbl_status.config(text="STATUS: ERROR", fg="red"))
            import traceback
            traceback.print_exc()

if __name__ == "__main__":
    root = tk.Tk()
    app = InteractiveDashboard(root)
    root.mainloop()