"""
virusScan.py - VirusTotal hash reputation checker.

This module deliberately uses only Python's built-in urllib package.
That means the project does not crash with "No module named requests" when it
is opened in PyCharm with a different Python interpreter.
"""

import json
import time
import urllib.error
import urllib.request


MAX_RETRIES = 3


class VirusScan:
    """
    Checks file hashes against VirusTotal API v3.

    The project can still scan files without a real VirusTotal API key. In that
    case, or if there is no internet connection, the method returns a safe
    fallback dictionary with malicious=0 so the rest of the scan can continue.
    """

    def __init__(self, api_key: str):
        self.api_key = (api_key or "").strip()
        self.url = "https://www.virustotal.com/api/v3/files/"

    def get_virus_total_score(self, file_hash: str, _retries: int = 0):
        """
        Send a hash to VirusTotal and return the last_analysis_stats dictionary.

        Returns examples:
            {"malicious": 0, ...}          - normal VirusTotal result
            {"not_found": True, ...}       - hash not found in VirusTotal
            {"vt_unavailable": True, ...}  - no key / network / API problem
        """
        if not file_hash:
            return {"vt_unavailable": True, "malicious": 0}

        if not self.api_key or self.api_key == "DEMO_KEY":
            print("[VT] No API key - skipping VirusTotal lookup")
            return {"vt_unavailable": True, "malicious": 0}

        if _retries >= MAX_RETRIES:
            print(f"[VT] Retry limit reached ({MAX_RETRIES}) - skipping")
            return {"vt_unavailable": True, "malicious": 0}

        request = urllib.request.Request(
            self.url + file_hash,
            headers={"x-apikey": self.api_key},
            method="GET",
        )

        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                raw = response.read().decode("utf-8")
                data = json.loads(raw)
                return data["data"]["attributes"]["last_analysis_stats"]

        except urllib.error.HTTPError as e:
            if e.code == 404:
                return {"not_found": True, "malicious": 0}
            if e.code == 429:
                wait = 15 * (2 ** _retries)
                print(f"[VT] Rate limit - waiting {wait} seconds")
                time.sleep(wait)
                return self.get_virus_total_score(file_hash, _retries + 1)
            print(f"[VT] HTTP error: {e.code}")
            return {"vt_unavailable": True, "malicious": 0, "error": e.code}

        except (urllib.error.URLError, TimeoutError) as e:
            print(f"[VT] Network error: {e}")
            return {"vt_unavailable": True, "malicious": 0}

        except Exception as e:
            print(f"[VT] Error: {e}")
            return {"vt_unavailable": True, "malicious": 0}

    def get_risk_level(self, stats: dict) -> tuple:
        """
        Convert VirusTotal stats into a readable project risk level.
        """
        if not stats or stats.get("vt_unavailable"):
            return "UNKNOWN", "?"
        if stats.get("not_found"):
            return "UNKNOWN", "?"

        malicious = stats.get("malicious", 0)
        if malicious == 0:
            return "CLEAN", "OK"
        if malicious < 3:
            return "LOW", "LOW"
        if malicious < 5:
            return "MEDIUM", "MED"
        if malicious < 10:
            return "HIGH", "HIGH"
        return "CRITICAL", "CRIT"
