"""One-shot Windows project file review dialog."""
import json
import sys
import tkinter as tk
from tkinter import ttk
from tkinter.scrolledtext import ScrolledText


def main() -> int:
    path, create, diff = json.load(sys.stdin.buffer)
    window = tk.Tk()
    window.title("Win LAN MCP · Запись файла")
    frame = ttk.Frame(window, padding=12)
    frame.pack(fill="both", expand=True)
    label = "Создать файл" if create else "Обновить файл"
    ttk.Label(frame, text=f"{label}\n{path}", wraplength=680).pack(anchor="w", pady=(0, 8))
    preview = ScrolledText(frame, wrap="none", width=90, height=24)
    preview.pack(fill="both", expand=True)
    scrollbar = ttk.Scrollbar(frame, orient="horizontal", command=preview.xview)
    scrollbar.pack(fill="x")
    preview.configure(xscrollcommand=scrollbar.set)
    preview.insert("1.0", diff or "(пустой файл или содержимое совпадает)")
    preview.configure(state="disabled")
    approved = False

    def approve():
        nonlocal approved
        approved = True
        window.destroy()

    ttk.Button(frame, text=label, command=approve).pack(side="right", pady=(8, 0))
    cancel = ttk.Button(frame, text="Отмена", command=window.destroy)
    cancel.pack(side="right", padx=8, pady=(8, 0))
    cancel.focus_set()
    window.bind("<Escape>", lambda _: window.destroy())
    window.attributes("-topmost", True)
    window.mainloop()
    return 0 if approved else 1


if __name__ == "__main__":
    sys.exit(main())
