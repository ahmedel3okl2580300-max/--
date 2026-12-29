
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import os
import base64
import secrets

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


APP_NAME = "Code Protector"
MAGIC = b"CPROTECT1"
ITERATIONS = 600_000


def make_key(password, salt):
    """Create an encryption key from the password."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    )

    key = kdf.derive(password.encode("utf-8"))
    return base64.urlsafe_b64encode(key)


def encrypt_data(data, password):
    salt = secrets.token_bytes(16)
    key = make_key(password, salt)

    encrypted = Fernet(key).encrypt(data)

    return MAGIC + salt + encrypted


def decrypt_data(data, password):
    if not data.startswith(MAGIC):
        raise ValueError("This is not a valid Code Protector file.")

    salt = data[len(MAGIC):len(MAGIC) + 16]
    encrypted = data[len(MAGIC) + 16:]

    if len(salt) != 16 or not encrypted:
        raise ValueError("The encrypted file is incomplete.")

    key = make_key(password, salt)

    return Fernet(key).decrypt(encrypted)


class CodeProtector:

    def __init__(self, root):
        self.root = root
        self.root.title(APP_NAME)
        self.root.geometry("950x650")
        self.root.minsize(780, 520)
        self.root.configure(bg="#111827")

        self.build_interface()

    def build_interface(self):
        # Main layout: editor on the left, large action buttons on the right.
        self.root.grid_columnconfigure(0, weight=1)
        self.root.grid_rowconfigure(2, weight=1)

        header = tk.Frame(self.root, bg="#111827")
        header.grid(row=0, column=0, columnspan=2, sticky="ew", padx=22, pady=(16, 8))

        tk.Label(
            header, text="CODE PROTECTOR", font=("Arial", 23, "bold"),
            bg="#111827", fg="#38bdf8"
        ).pack(anchor="w")
        tk.Label(
            header, text="Encrypt and protect your source code", font=("Arial", 11),
            bg="#111827", fg="white"
        ).pack(anchor="w", pady=(2, 0))

        password_frame = tk.Frame(self.root, bg="#111827")
        password_frame.grid(row=1, column=0, columnspan=2, sticky="ew", padx=22, pady=10)
        tk.Label(
            password_frame, text="Password:", bg="#111827", fg="white",
            font=("Arial", 11, "bold")
        ).pack(side="left")

        self.password = tk.Entry(password_frame, show="*", font=("Arial", 12), width=35)
        self.password.pack(side="left", padx=12)
        self.show_password = tk.BooleanVar(value=False)
        tk.Checkbutton(
            password_frame, text="Show", variable=self.show_password,
            command=self.toggle_password, bg="#111827", fg="white",
            selectcolor="#1e293b", activebackground="#111827",
            activeforeground="white"
        ).pack(side="left")

        workspace = tk.Frame(self.root, bg="#111827")
        workspace.grid(row=2, column=0, columnspan=2, sticky="nsew", padx=20, pady=(4, 8))
        workspace.grid_rowconfigure(1, weight=1)
        workspace.grid_columnconfigure(0, weight=1)

        tk.Label(
            workspace, text="Source Code Editor", bg="#111827", fg="#38bdf8",
            font=("Arial", 12, "bold")
        ).grid(row=0, column=0, sticky="w", pady=(0, 7))

        self.editor = tk.Text(
            workspace, font=("Consolas", 12), bg="#1e293b", fg="#e2e8f0",
            insertbackground="white", wrap="none", undo=True, relief="flat",
            padx=12, pady=12
        )
        self.editor.grid(row=1, column=0, sticky="nsew")

        # A dedicated side panel keeps every action visible and easy to reach.
        button_frame = tk.Frame(workspace, bg="#172033", width=205, padx=12, pady=14)
        button_frame.grid(row=0, column=1, rowspan=2, sticky="ns", padx=(14, 0))
        button_frame.grid_propagate(False)

        tk.Label(
            button_frame, text="ACTIONS", bg="#172033", fg="#94a3b8",
            font=("Arial", 10, "bold")
        ).pack(fill="x", pady=(2, 14))

        self.add_button(button_frame, "OPEN CODE", self.open_code, "#2563eb")
        self.add_button(button_frame, "ENCRYPT CODE", self.encrypt_code, "#059669")
        self.add_button(button_frame, "DECRYPT FILE", self.decrypt_file, "#7c3aed")
        self.add_button(button_frame, "CLEAR EDITOR", self.clear_editor, "#dc2626")

        self.status = tk.Label(
            self.root, text="Ready", bg="#111827", fg="#94a3b8",
            font=("Arial", 10), anchor="w"
        )
        self.status.grid(row=3, column=0, columnspan=2, sticky="ew", padx=22, pady=(0, 10))

    def add_button(self, parent, text, command, color):
        button = tk.Button(
            parent, text=text, command=command, bg=color, fg="white",
            activebackground=color, activeforeground="white",
            font=("Arial", 11, "bold"), relief="flat",
            padx=8, pady=15, cursor="hand2", bd=0
        )
        button.pack(fill="x", pady=7)

    def toggle_password(self):
        self.password.config(
            show="" if self.show_password.get() else "*"
        )

    def get_password(self):
        password = self.password.get()

        if len(password) < 12:
            messagebox.showwarning(
                "Password",
                "Use a password with at least 12 characters."
            )
            return None

        return password

    def open_code(self):
        path = filedialog.askopenfilename(
            title="Open source code",
            filetypes=[
                ("All files", "*.*"),
                ("Python", "*.py"),
                ("JavaScript", "*.js"),
                ("C++", "*.cpp"),
                ("Java", "*.java"),
                ("HTML", "*.html")
            ]
        )

        if not path:
            return

        try:
            with open(path, "r", encoding="utf-8-sig") as file:
                code = file.read()

            self.editor.delete("1.0", tk.END)
            self.editor.insert("1.0", code)

            self.status.config(
                text=f"Opened: {os.path.basename(path)}"
            )

        except UnicodeDecodeError:
            messagebox.showerror(
                "Error",
                "This file is not readable as UTF-8 text."
            )
        except OSError as error:
            messagebox.showerror("Error", str(error))

    def encrypt_code(self):
        password = self.get_password()

        if not password:
            return

        code = self.editor.get("1.0", "end-1c")

        if not code:
            messagebox.showwarning(
                "Warning",
                "Enter some source code first."
            )
            return

        path = filedialog.asksaveasfilename(
            title="Save encrypted code",
            defaultextension=".cpenc",
            filetypes=[("Protected files", "*.cpenc")]
        )

        if not path:
            return

        try:
            encrypted = encrypt_data(
                code.encode("utf-8"),
                password
            )

            with open(path, "wb") as file:
                file.write(encrypted)

            self.status.config(text="Encryption completed!")

            messagebox.showinfo(
                "Success",
                "Your code has been encrypted successfully."
            )

        except OSError as error:
            messagebox.showerror("Error", str(error))

    def decrypt_file(self):
        password = self.get_password()

        if not password:
            return

        path = filedialog.askopenfilename(
            title="Select encrypted file",
            filetypes=[
                ("Protected files", "*.cpenc"),
                ("All files", "*.*")
            ]
        )

        if not path:
            return

        try:
            with open(path, "rb") as file:
                encrypted = file.read()

            decrypted = decrypt_data(encrypted, password)
            code = decrypted.decode("utf-8")

            self.editor.delete("1.0", tk.END)
            self.editor.insert("1.0", code)

            self.status.config(text="Decryption completed!")

            messagebox.showinfo(
                "Success",
                "Your original code has been restored."
            )

        except InvalidToken:
            messagebox.showerror(
                "Encryption Error",
                "Wrong password or damaged encrypted file."
            )

        except (ValueError, UnicodeDecodeError) as error:
            messagebox.showerror("Error", str(error))

        except OSError as error:
            messagebox.showerror("File Error", str(error))

    def clear_editor(self):
        self.editor.delete("1.0", tk.END)
        self.status.config(text="Editor cleared")


if __name__ == "__main__":
    root = tk.Tk()
    app = CodeProtector(root)
    root.mainloop()
