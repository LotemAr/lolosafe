import threading
import time

from client import ScanClient
from server import Server


def run_server():
    Server().start()


threading.Thread(target=run_server, daemon=True).start()
time.sleep(5)

client = ScanClient("127.0.0.1", 9999)
client.connect()
print(client.register("lola", "Password123", "user"))
client.disconnect()
