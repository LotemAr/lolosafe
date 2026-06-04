"""
main.py - נקודת הכניסה הראשית לאפליקציה
מפעיל את ממשק המשתמש הגרפי (gui.py)
"""

from gui import App


def main():
    """הפעלת האפליקציה הגרפית"""
    app = App()
    app.mainloop()


if __name__ == "__main__":
    main()
