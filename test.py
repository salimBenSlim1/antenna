import subprocess, re, time
import matplotlib.pyplot as plt
from collections import defaultdict, deque

history = defaultdict(lambda: deque(maxlen=60))

def scan():
    out = subprocess.run(
        ["netsh", "wlan", "show", "networks", "mode=bssid"],
        capture_output=True, text=True, encoding="utf-8", errors="ignore"
    ).stdout
    nets, ssid = {}, None
    for line in out.splitlines():
        m = re.match(r"\s*SSID \d+ : (.*)", line)
        if m:
            ssid = m.group(1).strip() or "<hidden>"
        m = re.match(r"\s*Signal\s*: (\d+)%", line)
        if m and ssid:
            q = int(m.group(1))
            nets[ssid] = max(nets.get(ssid, -100), q / 2 - 100)  # approx dBm
    return nets

plt.ion()
fig, ax = plt.subplots(figsize=(10, 5))
while True:
    nets = scan()
    for s in set(history) | set(nets):
        history[s].append(nets.get(s, -100))
    ax.clear()
    for s, vals in history.items():
        ax.plot(vals, label=s)
    ax.set_ylim(-100, -20)
    ax.set_ylabel("Signal (dBm, approx)")
    ax.set_title("Nearby Wi-Fi signal strength")
    ax.legend(loc="upper left", fontsize=7)
    plt.pause(2)