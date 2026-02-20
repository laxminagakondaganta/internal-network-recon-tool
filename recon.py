import socket
import ipaddress
import argparse
import subprocess
import json
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
import xml.etree.ElementTree as ET
import sys


# ==============================
# BANNER
# ==============================

def print_banner():
    print("""
        ___
     .-'   '-.
    /         \\
   |           |
    \\         /
     '-._____.-'
          \\\\
           \\\\
            \\\\
    """)


#-------------------------
# Common ports
#-------------------------

COMMON_POETS = [20, 21 , 22, 25, 80, 443, 445]
MAX_HOST_THREADS = 100
MAX_PORT_THREADS = 200
PORT_RANGE = range(1, 1025)


#-------------------------
# Host Discovery
#-------------------------

def is_host_alive(ip):
    for port in COMMON_POETS:
        try:
             sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
             sock.settimeout(0.5)
             result = sock.connect_ex((str(ip), port))
             sock.close()

             if result == 0:
                 return True
        except:
            pass
    return False

def discover_hosts(network):
    print("[*] starting Host Discovery...")

    live_hosts=[]

    try:
        network_obj = ipaddress.ip_network(network, strict=False)
    except ValueError:
        print("[-] invalid network format")
        sys.exit(1)

    with ThreadPoolExecutor(max_workers=MAX_HOST_THREADS) as executor:
        tasks = {executor.submit(is_host_alive, ip): str(ip) for ip in network_obj}

        for task in as_completed(tasks):
            ip = tasks[task]
            try:
                if task.result():
                    print(f"[+] Host is live: {ip}")
                    live_hosts.append(ip)
            except:
                pass
    
    return live_hosts


#-------------------------
# Port Scanning
#-------------------------

def scan_port(ip,port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.5)
        result = sock.connect_ex((str(ip), port))
        sock.close()

        if result == 0:
            return port

    except:
        pass

    return None

def scan_ports(ip):
    print(f"[-] scanning ports on {ip}")
    open_ports = []

    with ThreadPoolExecutor(max_workers=MAX_PORT_THREADS) as executor:
        tasks = [executor.submit(scan_port, ip, port) for port in PORT_RANGE]

        for task in as_completed(tasks):
            result = task.result()

            if result:
                print(f" [+] port open: {result}")
                open_ports.append(result)

    return sorted(open_ports)


#-------------------------
# Nmap Integration
#-------------------------

def run_nmap_scan(ip):
    print(f"[*] running NMAP deep scan on {ip}")

    command = ["nmap", "-O", "-sV", "--script=default", "-T4", "-oX", "-", ip]

    try:
        result = subprocess.run(command, capture_output=True, text=True)
        return result.stdout
    
    except Exception as e:
        print(f"[-] Nmap scan failed on {ip}")
        return None
    

def parse_nmap_xml(xml_data):
    parsed = {
        "os": None,
        "services": []
    }

    if not xml_data:
        return parsed

    try:
        root = ET.fromstring(xml_data)

        # --------------------------
        # OS Detection
        # --------------------------
        os_match = root.find(".//osmatch")
        if os_match is not None:
            parsed["os"] = os_match.attrib.get("name")

        # --------------------------
        # Service Detection
        # --------------------------
        for port in root.findall(".//port"):
            portid = port.attrib.get("portid")
            state = port.find("state")
            service = port.find("service")

            # Only include open ports
            if state is not None and state.attrib.get("state") == "open":

                service_info = {
                    "port": portid,
                    "name": None,
                    "product": None,
                    "version": None
                }

                if service is not None:
                    service_info["name"] = service.attrib.get("name")
                    service_info["product"] = service.attrib.get("product")
                    service_info["version"] = service.attrib.get("version")

                parsed["services"].append(service_info)

    except Exception as e:
        print(f"[-] Error parsing Nmap XML: {e}")

    return parsed


#-------------------------
# Full Scan
#-------------------------

def full_scan(network):
    report = {}

    live_hosts = discover_hosts(network)

    if not live_hosts:
        print("[-] no live hosts found")
        return report
    
    for host in live_hosts:
        report[host] = {}

        open_ports = scan_ports(host)
        report[host]["open_ports"] = open_ports

        if open_ports:
            xml_output = run_nmap_scan(host)
            parsed_nmap = parse_nmap_xml(xml_output)
            report[host]["nmap"] = parsed_nmap
        else:
            report[host]["nmap"] = {}

    return report


#-------------------------
# Report Generation
#-------------------------

def save_report(data):
    filename = f"scan_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"

    try:
        with open(filename, 'w') as f:
            json.dump(data , f, indent=4)
        print(f"[+] Report saved as {filename}")
    except Exception as e:
        print("[+] Failed to save report: {e}")


#-------------------------
# Main Function
#-------------------------

def main():
    parser = argparse.ArgumentParser(description= "Internal Network Recon Automation Tool")

    parser.add_argument("-t", "--target", required = True, help = "Target Network (192.168.0.0/24)")

    args = parser.parse_args()

    print_banner()
    print("===== INTERNAL NETWORK RECON TOOL =====\n")

    results = full_scan(args.target)

    if results:
        save_report(results)
    else:
        print("[-] no results to save.")

if __name__ == "__main__":
    main()