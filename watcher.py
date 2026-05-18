import time
import os
from dotenv import load_dotenv

# Load our .env secrets
load_dotenv()
LOG_PATH = os.getenv("LOG_PATH")

def tail_log(filename):
    """
    Streams new lines from a log file.
    """
    try:
        with open(filename, 'r') as f:
            # Move to the end of the file so we don't process old history
            f.seek(0, os.SEEK_END)
            
            while True:
                line = f.readline()
                if not line:
                    # Sleep briefly to let the CPU breathe
                    time.sleep(0.1)
                    continue
                yield line
    except PermissionError:
        print(f"Error: Permission denied to read {filename}. Check 'adm' group.")
    except FileNotFoundError:
        print(f"Error: {filename} not found at {filename}.")

if __name__ == "__main__":
    print(f"--- Sentry Watcher Active: Monitoring {LOG_PATH} ---")
    try:
        for log_entry in tail_log(LOG_PATH):
            print(f"New Event: {log_entry.strip()}")
    except KeyboardInterrupt:
        print("\nWatcher stopped.")
