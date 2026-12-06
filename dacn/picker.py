"""Foreground native chooser helper. No target execution or file upload."""
import json
import sys


def main():
    import tkinter as tk
    from tkinter import filedialog
    if len(sys.argv) != 2 or sys.argv[1] not in ("FILE", "FOLDER"):
        return 2
    root = tk.Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    try:
        path = (filedialog.askopenfilename(parent=root, title="Chọn file để kiểm tra",
                    filetypes=[("Chương trình Windows", "*.exe *.dll"), ("Mọi file", "*.*")])
                if sys.argv[1] == "FILE" else filedialog.askdirectory(parent=root, title="Chọn thư mục để kiểm tra", mustexist=True))
        print(json.dumps({"path": path or None}, ensure_ascii=True))
    finally:
        root.destroy()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
