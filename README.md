# 🔍 Codmetric Internship - Task 4: Port Scanner with GUI

A fast, multi-threaded **Network Port Scanner** built in Python as part of the Codmetric Cybersecurity Internship. This tool features a modern, clean Graphical User Interface (GUI) powered by `CustomTkinter`, allowing security enthusiasts and professionals to scan target IPs or hostnames for open ports and identify potential network vulnerabilities efficiently.

---

## ✨ Features

* **Multi-Threaded Scanning:** Performs high-speed port scanning using Python's threading library.
* **Modern GUI:** Built with `CustomTkinter` providing a sleek, responsive, and dark-themed interface.
* **Custom & Common Scan Ranges:** Option to scan standard ports (like 21, 22, 80, 443) or a custom range (up to 65535).
* **Real-Time Results:** Displays discovered open ports and active services instantly during the scan.
* **Service Banner Detection:** Attempts to resolve the service name running on the identified open ports.
* **Error Handling:** Robust handling for host resolution failures, invalid IP inputs, and connection timeouts.

---

## 🛠️ Tech Stack & Libraries

* **Language:** Python 3.x
* **GUI Framework:** CustomTkinter
* **Networking:** Socket (Built-in)
* **Concurrency:** Threading (Built-in)

---

## 🚀 Installation & Usage

### 1. Prerequisites
Ensure you have Python installed on your system. Then, install the required GUI library using pip:
```bash
pip install customtkinter