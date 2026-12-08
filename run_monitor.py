
import time
from core.monitor import start_monitoring

observer = start_monitoring(r"D:\FIVS_Lab")

try:
    print("FIVS monitoring is active.")
    print("Modify or create a file inside D:\\FIVS_Lab.")
    print("Press CTRL+C to stop.")

    while True:
        time.sleep(1)

except KeyboardInterrupt:
    print("\nStopping monitoring...")

finally:
    observer.stop()
    observer.join()
    print("Monitoring stopped.")
