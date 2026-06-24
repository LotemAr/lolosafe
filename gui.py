"""
gui.py - Graphical interface for Lola.safe.

This file contains the complete desktop interface of the project.  The UI is
kept in English on purpose: Tkinter on Windows sometimes displays mixed
Hebrew/English text incorrectly, so the operational screen uses stable English
labels while the code comments explain the logic.

Main features in this file:
1. Login to a central server with username and password.
2. Register a new user and save it in the server-side users.db database.
3. Prevent duplicate usernames through the server/AuthManager layer.
4. Scan local folders and send encrypted scan results to the server.
5. View threats, scan results and connected clients according to user role.
"""

import os
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from server import Server


# ---------------------------------------------------------------------------
# Visual constants
# ---------------------------------------------------------------------------

C = {
    "bg": "#0a0e13",
    "panel": "#111820",
    "panel2": "#1a2332",
    "accent": "#00ff88",
    "accent2": "#00ccff",
    "danger": "#ff4444",
    "warn": "#ffaa00",
    "text": "#e0f0ff",
    "muted": "#607080",
    "border": "#1e3040",
}

FONT_TITLE = ("Courier New", 18, "bold")
FONT_HEADER = ("Courier New", 11, "bold")
FONT_BODY = ("Courier New", 10)
FONT_SMALL = ("Courier New", 9)

DEFAULT_API_KEY = os.getenv("VT_API_KEY", "DEMO_KEY")


class CyberButton(tk.Button):
    """
    Simple styled button used across the interface.

    I use a regular tk.Button instead of a custom nested widget.  This keeps the
    UI reliable in PyCharm and avoids blank popup/window issues on Windows.
    """

    def __init__(self, parent, text, command, color=None):
        self.color = color or C["accent"]
        super().__init__(
            parent,
            text=text,
            command=command,
            bg=C["panel"],
            fg=self.color,
            activebackground=self.color,
            activeforeground=C["bg"],
            font=FONT_HEADER,
            relief="flat",
            bd=1,
            padx=10,
            pady=7,
            cursor="hand2",
        )
        self.bind("<Enter>", self._on_hover)
        self.bind("<Leave>", self._off_hover)

    def _on_hover(self, _event):
        self.configure(bg=self.color, fg=C["bg"])

    def _off_hover(self, _event):
        self.configure(bg=C["panel"], fg=self.color)


class App(tk.Tk):
    """
    Main application window.

    The window contains all user actions in one place.  There is no separate
    login popup anymore; this makes the project easier to demonstrate and avoids
    the blank white dialog problem that appeared on some Windows setups.
    """

    def __init__(self):
        super().__init__()
        self.title("Lola.safe")
        self.geometry("1120x720")
        self.minsize(980, 620)
        self.configure(bg=C["bg"])

        self.client = None
        self._scanning = False
        self.api_key_var = tk.StringVar(value="")
        self._local_server_thread = None

        self._start_local_server()

        self._build_ui()

    def _start_local_server(self):
        """
        Start the local server automatically for the school demo.

        The project still supports several computers: other clients can connect
        to this computer's IP address while this server thread is running.
        """
        def run():
            try:
                Server().start()
            except OSError as exc:
                # Port already used: another server is already open, so the GUI can use it.
                if getattr(exc, "winerror", None) != 10048:
                    print(f"[GUI] Local server error: {exc}")
            except Exception as exc:
                print(f"[GUI] Local server error: {exc}")

        self._local_server_thread = threading.Thread(target=run, daemon=True)
        self._local_server_thread.start()

    # ------------------------------------------------------------------
    # UI construction
    # ------------------------------------------------------------------

    def _build_ui(self):
        self._build_header()
        self._build_body()
        self._build_statusbar()

    def _build_header(self):
        """Build the top title bar and connection status label."""
        bar = tk.Frame(self, bg=C["panel"])
        bar.pack(fill="x")

        tk.Frame(bar, bg=C["accent"], width=4).pack(side="left", fill="y")
        tk.Label(
            bar,
            text="LOLA.SAFE",
            bg=C["panel"],
            fg=C["accent"],
            font=FONT_TITLE,
            padx=16,
            pady=12,
        ).pack(side="left")
        tk.Label(
            bar,
            text="Cyber Protection System",
            bg=C["panel"],
            fg=C["muted"],
            font=FONT_SMALL,
        ).pack(side="left")

        self.conn_lbl = tk.Label(
            bar,
            text="Not connected",
            bg=C["panel"],
            fg=C["danger"],
            font=FONT_SMALL,
            padx=16,
        )
        self.conn_lbl.pack(side="right")
        tk.Frame(bar, bg=C["border"], height=1).pack(fill="x", side="bottom")

    def _build_body(self):
        body = tk.Frame(self, bg=C["bg"])
        body.pack(fill="both", expand=True, padx=16, pady=16)

        left = tk.Frame(body, bg=C["bg"], width=285)
        left.pack(side="left", fill="y", padx=(0, 16))
        left.pack_propagate(False)

        right = tk.Frame(body, bg=C["bg"])
        right.pack(side="right", fill="both", expand=True)

        # The scan panel is placed first so the user can always scan immediately.
        # Account controls are below it; the left column can scroll if the screen is short.
        self._build_scan_panel(left)
        self._build_connection_panel(left)
        self._build_log_panel(left)
        self._build_results_panel(right)

    def _build_connection_panel(self, parent):
        """
        Build login/register controls.

        Registration is sent to the server over the same encrypted channel as
        login.  The server stores users in users.db and rejects duplicate
        usernames, so the same user cannot be registered repeatedly.
        """
        box = self._panel(parent, "ACCOUNT")

        row = tk.Frame(box, bg=C["panel"])
        row.pack(fill="x", pady=(2, 6))

        ip_col = tk.Frame(row, bg=C["panel"])
        ip_col.pack(side="left", fill="x", expand=True, padx=(0, 6))
        self._label(ip_col, "Server IP")
        self.ip_var = tk.StringVar(value="127.0.0.1")
        self._entry(ip_col, self.ip_var)

        port_col = tk.Frame(row, bg=C["panel"])
        port_col.pack(side="left")
        self._label(port_col, "Port")
        self.port_var = tk.StringVar(value="9999")
        self._entry(port_col, self.port_var, width=7)

        self._label(box, "Username")
        self.username_var = tk.StringVar()
        self._entry(box, self.username_var)

        self._label(box, "Password")
        self.password_var = tk.StringVar()
        self._entry(box, self.password_var, show="*")

        action_row = tk.Frame(box, bg=C["panel"])
        action_row.pack(fill="x", pady=(6, 3))
        CyberButton(action_row, "Login", self._login, C["accent"]).pack(
            side="left", fill="x", expand=True, padx=(0, 4)
        )
        CyberButton(action_row, "Sign up", self._register_user, C["accent2"]).pack(
            side="left", fill="x", expand=True, padx=(4, 0)
        )

        self.role_var = tk.StringVar(value="user")

        CyberButton(box, "Disconnect", self._disconnect, C["danger"]).pack(fill="x", pady=(3, 2))

    def _build_scan_panel(self, parent):
        """Build folder scanning controls."""
        box = self._panel(parent, "SCAN")

        self._label(box, "Folder path")
        path_row = tk.Frame(box, bg=C["panel2"], padx=1, pady=1)
        path_row.pack(fill="x", pady=(2, 8))
        self.path_var = tk.StringVar()
        tk.Entry(
            path_row,
            textvariable=self.path_var,
            bg=C["panel2"],
            fg=C["text"],
            insertbackground=C["accent"],
            relief="flat",
            bd=0,
            font=FONT_BODY,
        ).pack(side="left", fill="x", expand=True, padx=6, pady=5)
        tk.Button(
            path_row,
            text="Browse",
            command=self._browse,
            bg=C["panel2"],
            fg=C["accent"],
            relief="flat",
            font=FONT_SMALL,
            cursor="hand2",
        ).pack(side="right", padx=4)

        self._label(box, "Hash type")
        self.hash_var = tk.StringVar(value="md5")
        hash_row = tk.Frame(box, bg=C["panel"])
        hash_row.pack(fill="x", pady=(2, 8))
        for value, label in [("md5", "MD5"), ("sha256", "SHA256")]:
            tk.Radiobutton(
                hash_row,
                text=label,
                variable=self.hash_var,
                value=value,
                bg=C["panel"],
                fg=C["text"],
                selectcolor=C["panel2"],
                activebackground=C["panel"],
                activeforeground=C["text"],
                font=FONT_SMALL,
            ).pack(side="left", padx=(0, 12))

        self.scan_btn = CyberButton(box, "Scan now", self._start_scan, C["accent"])
        self.scan_btn.pack(fill="x", pady=3)

        query_row = tk.Frame(box, bg=C["panel"])
        query_row.pack(fill="x", pady=(2, 0))
        self.threats_btn = tk.Button(query_row, text="Threats", command=self._show_threats,
                                     bg=C["panel"], fg=C["warn"], relief="flat",
                                     font=FONT_SMALL, cursor="hand2")
        self.threats_btn.pack(side="left", fill="x", expand=True)
        self.results_btn = tk.Button(query_row, text="Results", command=self._show_all,
                                     bg=C["panel"], fg=C["muted"], relief="flat",
                                     font=FONT_SMALL, cursor="hand2")
        self.results_btn.pack(side="left", fill="x", expand=True)
        self.clients_btn = tk.Button(query_row, text="Clients", command=self._show_clients,
                                     bg=C["panel"], fg=C["accent2"], relief="flat",
                                     font=FONT_SMALL, cursor="hand2")
        self.clients_btn.pack(side="left", fill="x", expand=True)

    def _build_log_panel(self, parent):
        box = self._panel(parent, "LOG")
        self.log_box = tk.Text(
            box,
            bg=C["panel2"],
            fg=C["muted"],
            font=("Courier New", 8),
            relief="flat",
            bd=0,
            height=9,
            state="disabled",
            wrap="word",
        )
        self.log_box.pack(fill="both", expand=True)

    def _build_results_panel(self, parent):
        tk.Label(
            parent,
            text="SCAN RESULTS",
            bg=C["bg"],
            fg=C["muted"],
            font=FONT_SMALL,
        ).pack(anchor="w", pady=(0, 6))

        frame = tk.Frame(parent, bg=C["border"], padx=1, pady=1)
        frame.pack(fill="both", expand=True)

        style = ttk.Style()
        style.theme_use("clam")
        style.configure(
            "Cyber.Treeview",
            background=C["panel2"],
            foreground=C["text"],
            fieldbackground=C["panel2"],
            rowheight=26,
            font=FONT_BODY,
            borderwidth=0,
        )
        style.configure(
            "Cyber.Treeview.Heading",
            background=C["panel"],
            foreground=C["accent"],
            font=FONT_SMALL,
            relief="flat",
        )
        style.map("Cyber.Treeview", background=[("selected", C["accent"])])

        self.tree = ttk.Treeview(frame, style="Cyber.Treeview", show="headings")
        sb = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        self._set_cols(["File", "Hash", "Type", "VT hits", "Rootkit", "Status"])

    def _build_statusbar(self):
        bar = tk.Frame(self, bg=C["panel"])
        bar.pack(fill="x", side="bottom")
        tk.Frame(bar, bg=C["border"], height=1).pack(fill="x")
        self.status_lbl = tk.Label(
            bar,
            text="Ready",
            bg=C["panel"],
            fg=C["muted"],
            font=FONT_SMALL,
            anchor="w",
            padx=12,
            pady=5,
        )
        self.status_lbl.pack(side="left")

    # ------------------------------------------------------------------
    # Small UI helpers
    # ------------------------------------------------------------------

    def _panel(self, parent, title):
        frame = tk.Frame(parent, bg=C["panel"], padx=10, pady=9)
        frame.pack(fill="x", pady=(0, 12))
        tk.Label(
            frame,
            text=title,
            bg=C["panel"],
            fg=C["muted"],
            font=FONT_SMALL,
        ).pack(anchor="w", pady=(0, 6))
        return frame

    def _label(self, parent, text):
        tk.Label(parent, text=text, bg=C["panel"], fg=C["text"], font=FONT_SMALL).pack(
            anchor="w", pady=(4, 0)
        )

    def _entry(self, parent, variable, width=None, show=None):
        entry = tk.Entry(
            parent,
            textvariable=variable,
            width=width,
            show=show,
            bg=C["panel2"],
            fg=C["text"],
            insertbackground=C["accent"],
            relief="flat",
            bd=4,
            font=FONT_BODY,
        )
        entry.pack(fill="x", pady=(2, 4))
        return entry

    def _set_cols(self, cols):
        self.tree.delete(*self.tree.get_children())
        self.tree["columns"] = cols
        widths = {
            "File": 210,
            "Hash": 220,
            "Type": 70,
            "VT hits": 80,
            "Rootkit": 80,
            "Status": 120,
            "User": 110,
            "Client": 160,
            "Time": 160,
            "Scans": 70,
        }
        for col in cols:
            self.tree.heading(col, text=col)
            self.tree.column(col, width=widths.get(col, 120), anchor="center")

    def _status(self, msg, kind="info"):
        colors = {
            "info": C["muted"],
            "ok": C["accent"],
            "error": C["danger"],
            "warn": C["warn"],
        }
        self.status_lbl.config(text=msg, fg=colors.get(kind, C["muted"]))

    def _log(self, msg):
        from datetime import datetime

        timestamp = datetime.now().strftime("%H:%M:%S")
        self.log_box.config(state="normal")
        self.log_box.insert("end", f"[{timestamp}] {msg}\n")
        self.log_box.see("end")
        self.log_box.config(state="disabled")

    def _read_connection_fields(self):
        """
        Validate and return the server connection fields.

        Returns:
            tuple[str, int, str, str] | None:
            (ip, port, username, password) if valid; otherwise None.
        """
        ip = self.ip_var.get().strip()
        username = self.username_var.get().strip()
        password = self.password_var.get()

        try:
            port = int(self.port_var.get().strip())
        except ValueError:
            messagebox.showerror("Invalid port", "Port must be a number.")
            return None

        if not (1024 <= port <= 65535):
            messagebox.showerror("Invalid port", "Port must be between 1024 and 65535.")
            return None
        if not ip or not username or not password:
            messagebox.showerror("Missing details", "Enter server IP, username and password.")
            return None

        return ip, port, username, password

    # ------------------------------------------------------------------
    # Account actions
    # ------------------------------------------------------------------

    def _login(self):
        """Connect to the server and authenticate an existing user."""
        fields = self._read_connection_fields()
        if not fields:
            return
        ip, port, username, password = fields

        def task():
            try:
                from client import ScanClient

                if self.client:
                    self.client.disconnect()
                    self.client = None

                client = ScanClient(host=ip, port=port)
                try:
                    client.connect()
                except ConnectionRefusedError:
                    if ip in ("127.0.0.1", "localhost"):
                        self._status("Starting local server...", "warn")
                        self._start_local_server()
                        time.sleep(5)
                        client.connect()
                    else:
                        raise
                if client.login(username, password):
                    self.client = client
                    role = client.role or "user"
                    self.after(
                        0,
                        lambda: self.conn_lbl.config(
                            text=f"Connected: {username} ({role})", fg=C["accent"]
                        ),
                    )
                    self._status(f"Connected as {username}", "ok")
                    self._log(f"Login success: {username} ({role})")
                    self.after(0, lambda: self._apply_role_permissions(role))
                else:
                    client.disconnect()
                    self._status("Login failed", "error")
                    self._log("Login failed: wrong username or password")
            except Exception as e:
                self._status(f"Connection error: {e}", "error")
                self._log(f"Connection error: {e}")

        threading.Thread(target=task, daemon=True).start()

    def _register_user(self):
        """
        Register a new user on the server.

        The server decides if the username is allowed.  If the username already
        exists in users.db, the server returns an error and the user is not
        created again.
        """
        fields = self._read_connection_fields()
        if not fields:
            return
        ip, port, username, password = fields
        role = self.role_var.get()

        if len(password) < 8:
            messagebox.showerror("Weak password", "Password must be at least 8 characters.")
            return

        def task():
            try:
                from client import ScanClient

                temp_client = ScanClient(host=ip, port=port)
                try:
                    temp_client.connect()
                except ConnectionRefusedError:
                    if ip in ("127.0.0.1", "localhost"):
                        self._status("Starting local server...", "warn")
                        self._start_local_server()
                        time.sleep(5)
                        temp_client.connect()
                    else:
                        raise
                ok, msg = temp_client.register(username, password, role)
                temp_client.disconnect()

                if ok:
                    self._status(f"User {username} registered", "ok")
                    self._log(f"Register success: {username} ({role})")
                    self.after(
                        0,
                        lambda: messagebox.showinfo(
                            "Registration complete",
                            "User was saved. You can now press Login with the same details.",
                        ),
                    )
                else:
                    self._status("Registration failed", "error")
                    self._log(f"Register failed: {msg}")
                    self.after(0, lambda: messagebox.showerror("Registration failed", msg))
            except Exception as e:
                self._status(f"Registration error: {e}", "error")
                self._log(f"Registration error: {e}")
                self.after(0, lambda: messagebox.showerror("Registration error", str(e)))

        threading.Thread(target=task, daemon=True).start()

    def _disconnect(self):
        """Disconnect the current logged-in client from the server."""
        if self.client:
            self.client.disconnect()
            self.client = None
            self.conn_lbl.config(text="Not connected", fg=C["danger"])
            self._status("Disconnected", "warn")
            self._log("Disconnected from server")
        else:
            self._status("No active connection", "info")

    def _set_button_enabled(self, button, enabled, color):
        if enabled:
            button.config(state="normal", fg=color, cursor="hand2")
        else:
            button.config(state="disabled", fg=C["muted"], cursor="arrow")

    def _apply_role_permissions(self, role):
        """
        Adjust visible controls to the logged-in role.
        This is only UI help; the server still enforces permissions securely.
        """
        is_admin = role == "admin"
        is_user = role == "user"
        self.scan_btn.config(state="normal" if is_user or is_admin else "disabled")
        self._set_button_enabled(self.threats_btn, True, C["warn"])
        self._set_button_enabled(self.results_btn, is_admin or is_user, C["accent"])
        self._set_button_enabled(self.clients_btn, is_admin, C["accent2"])
        if is_admin:
            self._status("Admin mode: full access", "ok")
        else:
            self._status("User mode: own scans + threats", "ok")

    # ------------------------------------------------------------------
    # Scan actions
    # ------------------------------------------------------------------

    def _browse(self):
        path = filedialog.askdirectory()
        if path:
            self.path_var.set(path)

    def _start_scan(self):
        """Start a folder scan in the background so the UI stays responsive."""
        path = self.path_var.get().strip()
        if not path:
            messagebox.showwarning("Missing folder", "Choose a folder to scan.")
            return
        if not os.path.exists(path):
            messagebox.showwarning("Invalid folder", "The selected folder does not exist.")
            return
        if self._scanning:
            messagebox.showinfo("Scan running", "Wait for the current scan to finish.")
            return

        self._scanning = True
        self._status("Scanning...", "warn")
        self._log(f"Starting scan: {path}")
        threading.Thread(target=self._scan_task, args=(path,), daemon=True).start()

    def _scan_task(self, path):
        try:
            hash_type = self.hash_var.get()

            if self.client:
                # Server mode: scan locally, then submit encrypted results.
                results = self.client.full_scan(path, hash_type)
            else:
                # Local demo mode: scan without saving results to the server.
                results = self._local_scan(path, hash_type)

            self.after(0, lambda: self._show_scan_results(results))
            threats = sum(
                1 for item in results if item.get("rootkit") or item.get("malicious", 0) > 0
            )
            self._status(f"Scan complete: {len(results)} files, {threats} threats", "ok")
            self._log(f"Scan complete: {len(results)} files, {threats} threats")
        except Exception as e:
            self._status(f"Scan error: {e}", "error")
            self._log(f"Scan error: {e}")
        finally:
            self._scanning = False

    def _local_scan(self, path, hash_type):
        from filescanner import FileScanner
        from rootkitDetector import RootkitDetector
        from virusScan import VirusScan

        scanner = FileScanner(path, hash_type)
        api_key = self.api_key_var.get().strip() or DEFAULT_API_KEY
        vt = VirusScan(api_key)
        rootkit = RootkitDetector()
        results = []

        for name, file_path in scanner.get_all_files():
            file_hash = scanner.calculate_file_hash(file_path)
            vt_result = vt.get_virus_total_score(file_hash) if file_hash else {}
            malicious = vt_result.get("malicious", 0) if isinstance(vt_result, dict) else 0
            is_rootkit = rootkit.scan_file(file_path)
            results.append(
                {
                    "name": name,
                    "file_name": name,
                    "hash": file_hash,
                    "file_hash": file_hash,
                    "hash_type": hash_type.upper(),
                    "malicious": malicious,
                    "rootkit": is_rootkit,
                }
            )
            self._log(f"Scanned: {name}")

        return results

    def _show_scan_results(self, results):
        self._set_cols(["File", "Hash", "Type", "VT hits", "Rootkit", "Status"])
        for row in results:
            malicious = row.get("malicious", 0)
            is_rootkit = bool(row.get("rootkit"))
            file_name = row.get("file_name") or row.get("name", "")
            file_hash = row.get("file_hash") or row.get("hash") or ""
            status = "DANGEROUS" if is_rootkit or malicious > 5 else "SUSPICIOUS" if malicious else "CLEAN"

            self.tree.insert(
                "",
                "end",
                values=(
                    file_name,
                    file_hash[:24] + ("..." if len(file_hash) > 24 else ""),
                    row.get("hash_type", ""),
                    malicious,
                    "YES" if is_rootkit else "NO",
                    status,
                ),
            )

    # ------------------------------------------------------------------
    # Server query actions
    # ------------------------------------------------------------------

    def _show_threats(self):
        if not self.client:
            self._status("Login first", "error")
            return

        def task():
            threats = self.client.get_threats()
            self.after(0, lambda: self._display_threats(threats))

        threading.Thread(target=task, daemon=True).start()

    def _display_threats(self, threats):
        self._set_cols(["File", "Hash", "Rootkit", "User", "Client", "Time"])
        for row in threats:
            self.tree.insert(
                "",
                "end",
                values=(
                    row.get("file_name", ""),
                    (row.get("file_hash") or "")[:24],
                    "YES" if row.get("rootkit") else "NO",
                    row.get("username", ""),
                    row.get("client_id", ""),
                    (row.get("scanned_at") or "")[:19],
                ),
            )
        self._status(f"Threats found: {len(threats)}", "warn" if threats else "ok")

    def _show_all(self):
        if not self.client:
            self._status("Login first", "error")
            return

        def task():
            results = self.client.get_all_results()
            self.after(0, lambda: self._display_all(results))

        threading.Thread(target=task, daemon=True).start()

    def _display_all(self, results):
        self._set_cols(["File", "Hash", "Type", "Rootkit", "User", "Client", "Time"])
        for row in results:
            self.tree.insert(
                "",
                "end",
                values=(
                    row.get("file_name", ""),
                    (row.get("file_hash") or "")[:24],
                    row.get("hash_type", ""),
                    "YES" if row.get("rootkit") else "NO",
                    row.get("username", ""),
                    row.get("client_id", ""),
                    (row.get("scanned_at") or "")[:19],
                ),
            )
        self._status(f"Results loaded: {len(results)}", "ok")

    def _show_clients(self):
        if not self.client:
            self._status("Login first", "error")
            return

        def task():
            clients = self.client.get_clients()
            self.after(0, lambda: self._display_clients(clients))

        threading.Thread(target=task, daemon=True).start()

    def _display_clients(self, clients):
        self._set_cols(["User", "Client", "Scans", "Time"])
        for row in clients:
            self.tree.insert(
                "",
                "end",
                values=(
                    row.get("username", ""),
                    row.get("address", ""),
                    row.get("scan_count", 0),
                    (row.get("connected_at") or "")[:19],
                ),
            )
        self._status(f"Clients loaded: {len(clients)}", "ok")


if __name__ == "__main__":
    App().mainloop()
