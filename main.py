"""
Shai Password Manager
A small cross-platform password generator and encrypted local vault.
Run: python main.py
"""
import base64
import hashlib
import json
import os
import secrets
import sqlite3
import string
import tkinter as tk
from tkinter import messagebox, simpledialog
from pathlib import Path

try:
    from cryptography.fernet import Fernet, InvalidToken
except ImportError:
    raise SystemExit("Missing dependency. Run: python -m pip install -r requirements.txt")

APP_DIR = Path.home() / ".shai_password_manager"
DB_PATH = APP_DIR / "vault.db"
SALT_PATH = APP_DIR / "salt.bin"
ITERATIONS = 600_000

BG = "#0b0b0b"
PANEL = "#171717"
WHITE = "#f5f5f5"
MUTED = "#a8a8a8"
BORDER = "#383838"
DANGER = "#ff6b6b"


def derive_key(master_password: str, salt: bytes) -> bytes:
    """Turn the master password into a Fernet key using scrypt."""
    raw = hashlib.scrypt(
        master_password.encode("utf-8"),
        salt=salt,
        n=2**15,
        r=8,
        p=1,
        dklen=32,
    )
    return base64.urlsafe_b64encode(raw)


def generate_password(length=32, use_upper=True, use_lower=True,
                      use_digits=True, use_symbols=True):
    """Generate a password with at least one character from each chosen group."""
    groups = []
    if use_upper:
        groups.append(string.ascii_uppercase)
    if use_lower:
        groups.append(string.ascii_lowercase)
    if use_digits:
        groups.append(string.digits)
    if use_symbols:
        groups.append("!@#$%^&*()-_=+[]{}:,.?")
    if not groups:
        raise ValueError("Choose at least one character type.")
    if length < len(groups):
        raise ValueError(f"Length must be at least {len(groups)} for the selected groups.")

    chars = [secrets.choice(group) for group in groups]
    all_chars = "".join(groups)
    chars.extend(secrets.choice(all_chars) for _ in range(length - len(chars)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


class Vault:
    def __init__(self, master_password: str):
        APP_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not SALT_PATH.exists():
            salt = secrets.token_bytes(16)
            fd = os.open(SALT_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(salt)
        salt = SALT_PATH.read_bytes()
        self.fernet = Fernet(derive_key(master_password, salt))
        self.db = sqlite3.connect(DB_PATH)
        self.db.execute("""
            CREATE TABLE IF NOT EXISTS entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                label TEXT NOT NULL UNIQUE,
                username BLOB,
                password BLOB NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        self.db.commit()
        # A verifier lets us detect a wrong master password without storing it.
        verifier_path = APP_DIR / "verifier.bin"
        if not verifier_path.exists():
            token = self.fernet.encrypt(b"SHAIVAULT_OK")
            fd = os.open(verifier_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(token)
        else:
            try:
                if self.fernet.decrypt(verifier_path.read_bytes()) != b"SHAIVAULT_OK":
                    raise InvalidToken
            except InvalidToken:
                self.db.close()
                raise ValueError("Wrong master password.")

    def save(self, label, username, password):
        self.db.execute(
            "INSERT INTO entries(label, username, password) VALUES (?, ?, ?) "
            "ON CONFLICT(label) DO UPDATE SET username=excluded.username, password=excluded.password",
            (label.strip(), self.fernet.encrypt(username.encode()),
             self.fernet.encrypt(password.encode()))
        )
        self.db.commit()

    def list_labels(self):
        return [row[0] for row in self.db.execute("SELECT label FROM entries ORDER BY label COLLATE NOCASE")]

    def get(self, label):
        row = self.db.execute("SELECT username, password FROM entries WHERE label=?", (label,)).fetchone()
        if not row:
            return None, None
        username = self.fernet.decrypt(row[0]).decode() if row[0] else ""
        password = self.fernet.decrypt(row[1]).decode()
        return username, password

    def delete(self, label):
        self.db.execute("DELETE FROM entries WHERE label=?", (label,))
        self.db.commit()

    def close(self):
        self.db.close()


class PasswordVaultApp:
    def __init__(self, root, vault):
        self.root = root
        self.vault = vault
        self.root.title("Shai Password Manager")
        self.root.geometry("900x650")
        self.root.minsize(760, 560)
        self.root.configure(bg=BG)
        self._build()
        self.refresh_entries()

    def style_button(self, parent, text, command, inverse=False):
        bg, fg = (WHITE, BG) if inverse else (PANEL, WHITE)
        return tk.Button(parent, text=text, command=command, bg=bg, fg=fg,
                         activebackground="#d9d9d9" if inverse else "#303030",
                         activeforeground=BG if inverse else WHITE,
                         relief="flat", bd=0, padx=16, pady=10,
                         font=("Arial", 10, "bold"), cursor="hand2")

    def _build(self):
        header = tk.Frame(self.root, bg=BG)
        header.pack(fill="x", padx=28, pady=(24, 10))
        tk.Label(header, text="SHAI", bg=BG, fg=WHITE, font=("Arial", 26, "bold")).pack(side="left")
        tk.Label(header, text="  PASSWORD VAULT", bg=BG, fg=MUTED,
                 font=("Arial", 10, "bold")).pack(side="left", pady=(10, 0))
        tk.Label(header, text="GENERATE  •  SAVE  •  COPY", bg=BG, fg=MUTED,
                 font=("Arial", 9)).pack(side="right", pady=(14, 0))

        body = tk.Frame(self.root, bg=BG)
        body.pack(fill="both", expand=True, padx=28, pady=12)
        left = tk.Frame(body, bg=PANEL, highlightbackground=BORDER, highlightthickness=1)
        left.pack(side="left", fill="both", expand=True, padx=(0, 10))
        right = tk.Frame(body, bg=PANEL, width=290, highlightbackground=BORDER, highlightthickness=1)
        right.pack(side="right", fill="y", padx=(10, 0))
        right.pack_propagate(False)

        tk.Label(left, text="PASSWORD GENERATOR", bg=PANEL, fg=WHITE,
                 font=("Arial", 12, "bold")).pack(anchor="w", padx=20, pady=(20, 5))
        tk.Label(left, text="Create a strong random password.", bg=PANEL, fg=MUTED,
                 font=("Arial", 9)).pack(anchor="w", padx=20)

        self.password_var = tk.StringVar()
        self.password_entry = tk.Entry(left, textvariable=self.password_var, bg="#080808", fg=WHITE,
                                       insertbackground=WHITE, relief="flat", font=("Consolas", 13),
                                       highlightthickness=1, highlightbackground=BORDER,
                                       highlightcolor=WHITE)
        self.password_entry.pack(fill="x", padx=20, pady=(18, 10), ipady=12)

        controls = tk.Frame(left, bg=PANEL)
        controls.pack(fill="x", padx=20)
        tk.Label(controls, text="Length", bg=PANEL, fg=WHITE).pack(side="left")
        self.length_var = tk.IntVar(value=32)
        tk.Spinbox(controls, from_=8, to=128, textvariable=self.length_var, width=6,
                   bg="#080808", fg=WHITE, buttonbackground=PANEL, relief="flat",
                   insertbackground=WHITE).pack(side="right")

        self.upper_var = tk.BooleanVar(value=True)
        self.lower_var = tk.BooleanVar(value=True)
        self.digits_var = tk.BooleanVar(value=True)
        self.symbols_var = tk.BooleanVar(value=True)
        options = tk.Frame(left, bg=PANEL)
        options.pack(fill="x", padx=16, pady=16)
        for label, var in [("A-Z", self.upper_var), ("a-z", self.lower_var),
                           ("0-9", self.digits_var), ("Symbols", self.symbols_var)]:
            tk.Checkbutton(options, text=label, variable=var, bg=PANEL, fg=WHITE,
                           selectcolor=BG, activebackground=PANEL, activeforeground=WHITE,
                           font=("Arial", 9)).pack(side="left", padx=4)

        actions = tk.Frame(left, bg=PANEL)
        actions.pack(fill="x", padx=20, pady=(0, 20))
        self.style_button(actions, "GENERATE", self.on_generate, True).pack(side="left")
        self.style_button(actions, "COPY", self.copy_generated).pack(side="left", padx=8)

        tk.Frame(left, bg=BORDER, height=1).pack(fill="x", padx=20)
        tk.Label(left, text="SAVE PASSWORD", bg=PANEL, fg=WHITE,
                 font=("Arial", 12, "bold")).pack(anchor="w", padx=20, pady=(18, 4))
        self.label_var = tk.StringVar()
        self.username_var = tk.StringVar()
        self._field(left, "Name / website / app", self.label_var)
        self._field(left, "Username or email (optional)", self.username_var)
        self.style_button(left, "SAVE TO ENCRYPTED VAULT", self.save_password, True).pack(
            anchor="w", padx=20, pady=(12, 20))

        tk.Label(right, text="SAVED PASSWORDS", bg=PANEL, fg=WHITE,
                 font=("Arial", 12, "bold")).pack(anchor="w", padx=18, pady=(20, 4))
        tk.Label(right, text="Select an item to retrieve it.", bg=PANEL, fg=MUTED,
                 font=("Arial", 9)).pack(anchor="w", padx=18, pady=(0, 12))
        list_frame = tk.Frame(right, bg=PANEL)
        list_frame.pack(fill="both", expand=True, padx=18)
        self.listbox = tk.Listbox(list_frame, bg="#080808", fg=WHITE, selectbackground=WHITE,
                                  selectforeground=BG, relief="flat", activestyle="none",
                                  font=("Arial", 10), highlightthickness=1,
                                  highlightbackground=BORDER)
        self.listbox.pack(fill="both", expand=True)
        self.listbox.bind("<<ListboxSelect>>", self.show_selected)
        self.style_button(right, "COPY SELECTED", self.copy_selected).pack(fill="x", padx=18, pady=(12, 6))
        self.style_button(right, "DELETE SELECTED", self.delete_selected).pack(fill="x", padx=18, pady=(0, 18))

        footer = tk.Label(self.root, text="Your vault is stored locally and encrypted with your master password.",
                          bg=BG, fg=MUTED, font=("Arial", 8))
        footer.pack(pady=(0, 14))

    def _field(self, parent, label, variable):
        tk.Label(parent, text=label, bg=PANEL, fg=MUTED, font=("Arial", 9)).pack(
            anchor="w", padx=20, pady=(8, 3))
        tk.Entry(parent, textvariable=variable, bg="#080808", fg=WHITE,
                 insertbackground=WHITE, relief="flat", font=("Arial", 10),
                 highlightthickness=1, highlightbackground=BORDER).pack(
                     fill="x", padx=20, ipady=8)

    def on_generate(self):
        try:
            password = generate_password(
                self.length_var.get(), self.upper_var.get(), self.lower_var.get(),
                self.digits_var.get(), self.symbols_var.get())
            self.password_var.set(password)
        except (ValueError, tk.TclError) as exc:
            messagebox.showerror("Cannot generate", str(exc))

    def copy_text(self, value):
        self.root.clipboard_clear()
        self.root.clipboard_append(value)
        self.root.update()
        messagebox.showinfo("Copied", "Copied to clipboard.")

    def copy_generated(self):
        if self.password_var.get():
            self.copy_text(self.password_var.get())
        else:
            messagebox.showwarning("Nothing to copy", "Generate a password first.")

    def save_password(self):
        label, password = self.label_var.get().strip(), self.password_var.get()
        if not label or not password:
            messagebox.showwarning("Missing information", "Enter a name and generate a password first.")
            return
        try:
            self.vault.save(label, self.username_var.get().strip(), password)
            self.refresh_entries()
            self.label_var.set("")
            self.username_var.set("")
            messagebox.showinfo("Saved", "Password saved in the encrypted vault.")
        except sqlite3.IntegrityError:
            messagebox.showerror("Save error", "Could not save this entry.")

    def refresh_entries(self):
        self.listbox.delete(0, tk.END)
        for label in self.vault.list_labels():
            self.listbox.insert(tk.END, label)

    def selected_label(self):
        selected = self.listbox.curselection()
        return self.listbox.get(selected[0]) if selected else None

    def show_selected(self, _event=None):
        label = self.selected_label()
        if label:
            username, password = self.vault.get(label)
            self.password_var.set(password)
            self.label_var.set(label)
            self.username_var.set(username)

    def copy_selected(self):
        label = self.selected_label()
        if not label:
            messagebox.showwarning("Select an item", "Choose a saved password first.")
            return
        _, password = self.vault.get(label)
        self.copy_text(password)

    def delete_selected(self):
        label = self.selected_label()
        if not label:
            messagebox.showwarning("Select an item", "Choose an item first.")
            return
        if messagebox.askyesno("Confirm deletion", f"Delete '{label}' from the vault?"):
            self.vault.delete(label)
            self.refresh_entries()
            self.password_var.set("")
            self.label_var.set("")
            self.username_var.set("")

    def close(self):
        self.vault.close()
        self.root.destroy()


def main():
    root = tk.Tk()
    root.withdraw()
    master = simpledialog.askstring("Unlock Password Vault",
                                    "Create a master password (first use) or enter it to unlock:",
                                    show="*")
    if not master:
        root.destroy()
        return
    try:
        vault = Vault(master)
    except ValueError as exc:
        messagebox.showerror("Unlock failed", str(exc))
        root.destroy()
        return
    root.deiconify()
    app = PasswordVaultApp(root, vault)
    root.protocol("WM_DELETE_WINDOW", app.close)
    root.mainloop()


if __name__ == "__main__":
    main()
