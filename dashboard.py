# Smart Network Security Dashboard
# Scan network, check ports, risks, and get tiny AI advice /

import nmap  # real network scanning (: 
from fpdf import FPDF  # PDF reports 
import matplotlib.pyplot as plt  # visualize risk levels :)
import json  # save scan history  /:
import tkinter as tk
from tkinter import ttk, messagebox  # GUI stuff 
from datetime import datetime  # timestamps 
import os  # folders 
import threading  # keep GUI responsive 
import random  # simulate weak passwords/vulns 
from sklearn.preprocessing import MinMaxScaler  # scale risk score 

# ----------------- SAVE HISTORY -----------------
def save_history(devices):
    """Save scan snapshot with timestamp (: /:)"""
    if not os.path.exists("history"):
        os.mkdir("history")  # create folder if missing (:
    filename = f"history/scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(filename, 'w') as f:
        json.dump(devices, f, indent=4)

# ----------------- AI ADVICE -----------------
def ai_port_advice(open_ports, weak_password, known_vuln_count):
    """Tiny AI advice for each host (: /:)"""
    advice = []
    for port in open_ports:
        if port == 22:
            advice.append("SSH open")
        elif port == 80:
            advice.append("HTTP open")
        else:
            advice.append(f"Port {port} open")
    if weak_password:
        advice.append("Weak password detected")
    if known_vuln_count > 0:
        advice.append(f"{known_vuln_count} known vuln(s)")
    if not open_ports:
        advice.append("All ports closed")
    return " | ".join(advice)

# ----------------- SCAN HOST -----------------
def scan_host(host, devices, tree):
    """Scan a single host (: /:)"""
    nm = nmap.PortScanner()
    try:
        nm.scan(hosts=host, arguments='-p 1-1024')  # scan common ports (: /:)
        open_ports = []
        if 'tcp' in nm[host]:
            open_ports = [p for p in nm[host]['tcp'] if nm[host]['tcp'][p]['state']=='open']
        status = nm[host].state()
    except:
        open_ports = []
        status = "down"  # failed scan  /

    # simulate weak password / vuln (:
    weak_password = random.choice([True, False])
    known_vuln_count = random.randint(0, 2)

    # simple banner detection (
    banner_info = "Unknown"
    if 22 in open_ports:
        banner_info = "SSH"
    if 80 in open_ports:
        banner_info = "HTTP"
    
    # ----------------- REALISTIC RISK SCORING ) -----------------
    risk_score = 0
    risk_score += len(open_ports) * 3  # every open port counts a lot 
    if weak_password:
        risk_score += 5  # weak password is critical (
    risk_score += known_vuln_count * 2  # known vulns matter 

    if risk_score < 5:
        risk = "Low"
    elif risk_score < 8:
        risk = "Medium"
    else:
        risk = "High"  # now even 2 ports + weak pw is high risk 

    # AI advice (: 
    advice = ai_port_advice(open_ports, weak_password, known_vuln_count)
    
    # save info /:
    device_info = {
        'ip': host,
        'status': status,
        'open_ports': open_ports,
        'weak_password': weak_password,
        'known_vuln': known_vuln_count,
        'banner': banner_info,
        'risk': risk,
        'ai_advice': advice
    }
    devices.append(device_info)

    # update GUI safely :)
    color = 'green' if risk == "Low" else 'orange' if risk == "Medium" else 'red'
    tree.after(0, lambda: tree.insert("", tk.END, values=(
        host, status, ",".join(map(str, open_ports)), weak_password,
        known_vuln_count, banner_info, risk, advice
    ), tags=(color,)))
    tree.after(0, lambda: tree.tag_configure('green', foreground='green'))
    tree.after(0, lambda: tree.tag_configure('orange', foreground='orange'))
    tree.after(0, lambda: tree.tag_configure('red', foreground='red'))

# ----------------- RUN SCAN -----------------
def run_scan_thread():
    threading.Thread(target=run_scan).start()  

def run_scan():
    devices = []
    for row in tree.get_children():  # clear old (: 
        tree.delete(row)

    # discover hosts 
    nm = nmap.PortScanner()
    nm.scan(hosts='192.168.1.0/24', arguments='-sn')
    hosts = nm.all_hosts()
    if not hosts:
        messagebox.showinfo("Scan", "No hosts found (: /:)")
        return

    for host in hosts:  # scan each host soooooo
        scan_host(host, devices, tree)
    
    save_history(devices)
    generate_pdf(devices)
    export_json(devices)
    export_csv(devices)
    show_graph(devices)

# ----------------- REPORTS -----------------
def generate_pdf(devices):
    """Generate PDF report (: /:)"""
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Arial", "B", 16)
    pdf.cell(0, 10, "Network Security Report", ln=True, align="C")
    pdf.ln(10)

    pdf.set_font("Arial", "B", 12)
    headers = ["IP","Status","Ports","Weak PW","Vulns","Banner","Risk","Advice"]
    widths = [25,20,40,20,20,30,15,50]
    for h, w in zip(headers, widths):
        pdf.cell(w,10,h,1)
    pdf.ln()

    pdf.set_font("Arial","",12)
    for d in devices:
        pdf.cell(25,10,d['ip'],1)
        pdf.cell(20,10,d['status'],1)
        pdf.cell(40,10,",".join(map(str,d['open_ports'])),1)
        pdf.cell(20,10,str(d['weak_password']),1)
        pdf.cell(20,10,str(d['known_vuln']),1)
        pdf.cell(30,10,d['banner'],1)
        pdf.cell(15,10,d['risk'],1)
        pdf.cell(50,10,d['ai_advice'][:50]+"..." if len(d['ai_advice'])>50 else d['ai_advice'],1)
        pdf.ln()
    pdf.output("network_report.pdf")
    messagebox.showinfo("PDF","PDF report ready (: /:)")

def export_json(devices):
    with open('network_report.json', 'w') as f:
        json.dump(devices, f, indent=4)
    messagebox.showinfo("JSON","JSON report ready (: /:)")

def export_csv(devices):
    import csv
    with open('network_report.csv','w',newline='') as f:
        writer = csv.writer(f)
        writer.writerow(["IP","Status","Ports","Weak PW","Vulns","Banner","Risk","Advice"])
        for d in devices:
            writer.writerow([
                d['ip'], d['status'], ",".join(map(str,d['open_ports'])), d['weak_password'],
                d['known_vuln'], d['banner'], d['risk'], d['ai_advice']
            ])
    messagebox.showinfo("CSV","CSV report ready (: /:)")

# ----------------- VISUALIZATION -----------------
def show_graph(devices):
    """Show risk chart (: /:)"""
    risks = {'Low':0, 'Medium':0, 'High':0}
    for d in devices:
        if d['risk'] == "Low":
            risks['Low'] +=1
        elif d['risk'] == "Medium":
            risks['Medium'] +=1
        else:
            risks['High'] +=1
    colors = ['green','orange','red']
    plt.figure(figsize=(6,4))
    plt.bar(risks.keys(), risks.values(), color=colors)
    plt.title("Device Risk Levels (: /:)")
    plt.xlabel("Risk")
    plt.ylabel("Number of Devices")
    plt.savefig("risk_chart.png")
    plt.show()

# ----------------- GUI -----------------
root = tk.Tk()
root.title("Smart Network Security Dashboard")
root.geometry("1000x600")
root.configure(bg="#1e1e2f")

title = tk.Label(root, text="Smart Network Security Dashboard", font=("Arial",22,"bold"), bg="#1e1e2f", fg="cyan")
title.pack(pady=10)

columns = ("IP","Status","Ports","Weak PW","Vulns","Banner","Risk","Advice")
tree = ttk.Treeview(root, columns=columns, show='headings', height=15)
style = ttk.Style()
style.configure("Treeview", background="#2b2b40", foreground="white", rowheight=25, fieldbackground="#2b2b40")
style.configure("Treeview.Heading", font=("Arial",12,"bold"), background="#33334d", foreground="white")

for col in columns:
    tree.heading(col, text=col)
    tree.column(col, width=120)
tree.pack(pady=20, fill=tk.BOTH, expand=True)

scan_btn = tk.Button(root, text="🔍 Scan Network", command=run_scan_thread, bg="cyan", fg="black", font=("Arial",14,"bold"), relief="raised", bd=3)
scan_btn.pack(pady=10)

root.mainloop()
