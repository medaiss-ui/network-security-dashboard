Smart Network Security Dashboard
📌 Description 

This project is a smart network security dashboard built in Python.
It scans devices on the local network, detects open ports, evaluates weak passwords, checks for known vulnerabilities, and provides risk analysis with AI-style advice.

🚀 Features 

🔍 Scans all devices on the local network using Nmap (ports 1–1024).

🔑 Detects weak passwords and known vulnerabilities.

⚖️ Calculates a custom risk score and scales it with Scikit-learn MinMaxScaler.

🤖 Provides AI-style security advice based on scan results.

📊 Generates professional reports in PDF (FPDF), CSV, and JSON.

📈 Visualizes risk distribution with Matplotlib bar charts.

🖥️ Includes a responsive Tkinter GUI with live updates and color-coded risk indicators.

🛠️ Tech Stack 

Python 3

Nmap (python-nmap)

Tkinter (GUI)

Matplotlib (visualization)

FPDF (PDF reports)

Scikit-learn (risk scaling)

JSON / CSV (data export)
===========================================================================================================================
📂 Installation & Usage 
# 1. Clone the repo
git clone https://github.com/myuser/SmartNetworkSecurityDashboard.git

# 2. Go to project folder
cd SmartNetworkSecurityDashboard

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the program
python dashboard.py
===========================================================================================================================
🇫🇷 Version Française
📌 Description 

Ce projet est un tableau de bord intelligent de sécurité réseau développé en Python.
Il analyse les appareils connectés au réseau local, détecte les ports ouverts, identifie les mots de passe faibles, vérifie les vulnérabilités connues et fournit une analyse des risques avec des conseils intelligents.

🚀 Fonctionnalités

🔍 Analyse tous les appareils du réseau local avec Nmap (ports 1–1024).

🔑 Détection des mots de passe faibles et des vulnérabilités connues.

⚖️ Calcul d’un score de risque personnalisé et normalisation avec Scikit-learn MinMaxScaler.

🤖 Fournit des conseils de sécurité intelligents basés sur les résultats du scan.

📊 Génère des rapports professionnels en PDF (FPDF), CSV et JSON.

📈 Visualise la répartition des risques avec des graphiques à barres Matplotlib.

🖥️ Comprend une interface Tkinter interactive avec mises à jour en direct et indicateurs colorés.

🛠️ Technologies utilisées 

Python 3

Nmap (python-nmap)

Tkinter (interface graphique)

Matplotlib (visualisation)

FPDF (rapports PDF)

Scikit-learn (normalisation des scores)

JSON / CSV (export des données)