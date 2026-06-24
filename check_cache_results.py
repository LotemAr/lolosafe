import os
import threading
import time

from client import ScanClient
from server import Server


SCAN_DIR = "cache_test_folder"
os.makedirs(SCAN_DIR, exist_ok=True)
with open(os.path.join(SCAN_DIR, "same_file.txt"), "w", encoding="utf-8") as f:
    f.write("same content for cache test")


def run_server():
    Server().start()


threading.Thread(target=run_server, daemon=True).start()
time.sleep(5)

client = ScanClient("127.0.0.1", 9999)
client.connect()
client.register("cacheuser", "Password123", "user")
assert client.login("cacheuser", "Password123")
first = client.full_scan(SCAN_DIR, "md5")
second = client.full_scan(SCAN_DIR, "md5")
results = client.get_all_results()
print("FIRST", len(first), first[0].get("cached"))
print("SECOND", len(second), second[0].get("cached"))
print("RESULTS", len(results))
client.disconnect()
