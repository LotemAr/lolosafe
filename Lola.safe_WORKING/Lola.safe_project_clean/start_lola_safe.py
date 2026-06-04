"""
start_lola_safe.py - הפעלה פשוטה להדגמה

הקובץ מפעיל את השרת ברקע ואז פותח את ממשק Lola.safe.
כך לא צריך לפתוח ידנית שני קבצים שונים בזמן ההגשה.
"""

from __future__ import annotations

import threading
import time
import traceback
from pathlib import Path

from gui import App
from server import Server


def run_server_in_background() -> None:
    """Run the TCP server in a daemon thread for the local demo."""
    try:
        Server().start()
    except OSError as exc:
        # If the port is already used, the GUI can still connect to the existing server.
        if getattr(exc, "winerror", None) != 10048:
            Path("start_error.log").write_text(traceback.format_exc(), encoding="utf-8")
            raise
    except Exception:
        Path("start_error.log").write_text(traceback.format_exc(), encoding="utf-8")
        raise


def main() -> None:
    server_thread = threading.Thread(target=run_server_in_background, daemon=True)
    server_thread.start()
    time.sleep(2)

    app = App()
    app.mainloop()


if __name__ == "__main__":
    main()
