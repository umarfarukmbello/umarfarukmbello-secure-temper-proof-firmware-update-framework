import tkinter as tk
from tkinter import scrolledtext
import subprocess
import threading
import queue
import sys
import os

class SecurityDashboard:
    def __init__(self, root):
        self.root = root
        self.root.title("Secure Firmware Update - Security Operations Center")
        self.root.geometry("900x650")
        self.root.configure(bg="#1e1e1e")

        # Header
        header_frame = tk.Frame(root, bg="#1e1e1e")
        header_frame.pack(pady=10)
        
        tk.Label(header_frame, text="SECURE FIRMWARE UPDATE FRAMEWORK", 
                 font=("Consolas", 18, "bold"), bg="#1e1e1e", fg="#00ff00").pack()
        tk.Label(header_frame, text="Real-time Vulnerability Assessment & Patching System", 
                 font=("Arial", 10), bg="#1e1e1e", fg="#aaaaaa").pack()

        # Status Bar
        self.status_var = tk.StringVar()
        self.status_var.set("SYSTEM STATUS: IDLE")
        self.status_label = tk.Label(root, textvariable=self.status_var, 
                               font=("Consolas", 12, "bold"), bg="#333333", fg="cyan", width=80, pady=5)
        self.status_label.pack(pady=5)

        # Console Output Area
        self.console = scrolledtext.ScrolledText(root, font=("Consolas", 10), 
                                                bg="black", fg="#cccccc", 
                                                insertbackground="white")
        self.console.pack(expand=True, fill='both', padx=20, pady=10)
        
        # Color Tags
        self.console.tag_config("SUCCESS", foreground="#00ff00") # Green
        self.console.tag_config("ERROR", foreground="#ff3333")   # Red
        self.console.tag_config("INFO", foreground="#ffff00")    # Yellow
        self.console.tag_config("HEADER", foreground="#00ffff", font=("Consolas", 11, "bold")) # Cyan
        self.console.tag_config("NORMAL", foreground="#cccccc")  # Grey

        # Control Panel
        btn_frame = tk.Frame(root, bg="#1e1e1e")
        btn_frame.pack(pady=20)
        
        self.run_btn = tk.Button(btn_frame, text="▶ INITIATE SECURE UPDATE", 
                                command=self.start_demo,
                                font=("Consolas", 12, "bold"), 
                                bg="#006600", fg="white", 
                                activebackground="#004400", activeforeground="white",
                                padx=20, pady=10, borderwidth=0)
        self.run_btn.pack(side=tk.LEFT, padx=10)

        self.exit_btn = tk.Button(btn_frame, text="EXIT", 
                                command=root.quit,
                                font=("Consolas", 12, "bold"), 
                                bg="#660000", fg="white", 
                                activebackground="#440000", activeforeground="white",
                                padx=20, pady=10, borderwidth=0)
        self.exit_btn.pack(side=tk.LEFT, padx=10)

        self.queue = queue.Queue()
        self.root.after(100, self.process_queue)

    def log(self, message, tag="NORMAL"):
        self.queue.put((message, tag))

    def process_queue(self):
        while not self.queue.empty():
            msg, tag = self.queue.get()
            self.console.insert(tk.END, msg + "\n", tag)
            self.console.see(tk.END)
        self.root.after(100, self.process_queue)

    def start_demo(self):
        self.run_btn.config(state=tk.DISABLED, bg="#333333")
        self.console.delete(1.0, tk.END)
        self.status_var.set("SYSTEM STATUS: EXECUTING SECURITY PROTOCOLS...")
        self.status_label.config(fg="yellow")
        
        t = threading.Thread(target=self.run_script)
        t.daemon = True
        t.start()

    def run_script(self):
        # Force unbuffered python output so we see it immediately
        python_cmd = sys.executable
        process = subprocess.Popen(
            [python_cmd, "-u", "demo.py"], 
            stdout=subprocess.PIPE, 
            stderr=subprocess.STDOUT, # Merge stderr into stdout
            text=True,
            bufsize=1,
            cwd=os.getcwd()
        )

        for line in process.stdout:
            line = line.strip()
            if not line: continue
            
            # Remove ANSI color codes from demo.py if they exist
            clean_line = self.clean_ansi(line)

            if "SUCCESS" in clean_line or "[✔]" in clean_line:
                self.log(clean_line, "SUCCESS")
            elif "Failed" in clean_line or "Error" in clean_line or "Traceback" in clean_line or "[✖]" in clean_line:
                self.log(clean_line, "ERROR")
            elif "PHASE" in clean_line:
                self.log("\n" + clean_line, "HEADER")
            elif "[i]" in clean_line:
                self.log(clean_line, "INFO")
            else:
                self.log(clean_line, "NORMAL")

        return_code = process.wait()
        
        if return_code == 0:
            self.status_var.set("SYSTEM STATUS: OPERATION SUCCESSFUL")
            self.status_label.config(fg="#00ff00")
        else:
            self.status_var.set("SYSTEM STATUS: OPERATION FAILED")
            self.status_label.config(fg="#ff0000")

        self.root.after(0, lambda: self.run_btn.config(state=tk.NORMAL, bg="#006600"))

    def clean_ansi(self, text):
        # Simple cleaner to remove the terminal color codes from demo.py
        import re
        ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
        return ansi_escape.sub('', text)

if __name__ == "__main__":
    root = tk.Tk()
    app = SecurityDashboard(root)
    root.mainloop()