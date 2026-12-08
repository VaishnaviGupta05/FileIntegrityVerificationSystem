
import time
from core.monitor import start_monitoring

observer = start_monitoring(r"D:\FIVS_Lab")

try:
    print("Monitoring active. Change a file inside D:\\FIVS_Lab.")
    print("Press CTRL+C to stop.")

    while True:
        time.sleep(1)

except KeyboardInterrupt:
    print("\nStopping FIVS monitoring...")

finally:
    observer.stop()
    observer.join()
    print("Monitoring stopped.")
