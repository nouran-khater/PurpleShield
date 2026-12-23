import time, psutil
from agent.config import load_config
from agent.event_store import JsonlEventStore
from agent.process_monitor import ProcessMonitor
from agent.file_monitor import start_file_monitor

cfg = load_config()
store = JsonlEventStore(cfg["log_path"], cfg["rotate_mb"])
procmon = ProcessMonitor(
    store,
    interval=cfg.get("process_poll_seconds", 1.0),
    guess_confidence=cfg.get("guess_confidence", 0.2),
)
procmon.start()
observer, handler = start_file_monitor(store, procmon, cfg)
print("PurpleShield agent running. Ctrl+C to stop.")

me = psutil.Process()
me.cpu_percent(None)
every = cfg.get("baseline_print_seconds", 30)
try:
    while True:
        time.sleep(every)
        print(f"[baseline] CPU={me.cpu_percent(None):.1f}%  RAM={me.memory_info().rss/1024/1024:.0f} MB"
              f"  backlog={handler.backlog()}  dropped={handler.dropped}")
except KeyboardInterrupt:
    observer.stop()
    observer.join()
    handler.stop()
    procmon.stop()
