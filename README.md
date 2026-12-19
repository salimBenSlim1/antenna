# Wi-Fi Frame Lab

Small educational tools for exploring Wi-Fi beacon frames and signal strength.

## Wi-Fi frame lab

`wifi_wave_lab.py` scans nearby networks on Windows, builds an illustrative
802.11 beacon frame, decodes its fields, and generates `wifi_frame_lab.html`.
The WPA2 handshake shown in the report is simulated; it does not connect to a
network or capture traffic.

Run with sample data (no Wi-Fi scan):

```powershell
python wifi_wave_lab.py --demo
```

Or build a report from the networks visible to your Windows computer:

```powershell
python wifi_wave_lab.py
```

The generated report includes the selected network's SSID and radio MAC
address. Review it before sharing or publishing it. Use `--no-open` to avoid
opening the report automatically, or `--out PATH` to choose another output
file. The checked-in HTML report uses synthetic demo data.

## Signal monitor

`test.py` plots nearby Wi-Fi signal strength on Windows. Install its
dependency first:

```powershell
python -m pip install -r requirements.txt
python test.py
```

Press `Ctrl+C` to stop the live plot.

Both tools read local Wi-Fi scan results; they do not upload scan data.
