import re

filepath = 'c:/Users/kiran/OneDrive/Documents/Anti-Gravity/Dashboard_new/frontend/js/main.js'

with open(filepath, 'r', encoding='utf-8') as f:
    text = f.read()

patterns = [
    (r"const metaIface\s*=\s*document\.getElementById\('meta-interface'\);\s*if\s*\(metaIface\s*&&\s*interfaceSelect\)\s*\{\s*metaIface\.innerText\s*=\s*(.*?);\s*\}",
     r"if (interfaceSelect) {\n                setText('meta-interface', \1);\n            }"),
    
    (r"const lastPacketMeta\s*=\s*document\.getElementById\('meta-last-packet'\);\s*if\s*\(lastPacketMeta\s*&&\s*isMonitoring\)\s*\{\s*const diff\s*=\s*Math\.floor\(\(Date\.now\(\)\s*-\s*lastPacketTime\)\s*/\s*1000\);\s*lastPacketMeta\.innerText\s*=\s*(.*?);\s*\}",
     r"if (isMonitoring) {\n                const diff = Math.floor((Date.now() - lastPacketTime) / 1000);\n                setText('meta-last-packet', \1);\n            }"),

    (r"const healthLost\s*=\s*document\.getElementById\(\"stat-lost-health\"\);\s*if\s*\(healthLost\)\s*healthLost\.innerText\s*=\s*(.*?);",
     r"setText('stat-lost-health', \1);"),
     
    (r"const healthRtt\s*=\s*document\.getElementById\(\"stat-rtt-health\"\);\s*if\s*\(healthRtt\)\s*healthRtt\.innerText\s*=\s*(.*?);",
     r"setText('stat-rtt-health', \1);"),
     
    (r"const elSent\s*=\s*document\.getElementById\(\"stat-sent\"\);\s*// Update in Traffic view if elements exist\s*if\s*\(elSent\)\s*elSent\.innerText\s*=\s*(.*?);",
     r"// Update in Traffic view if elements exist\n            setText('stat-sent', \1);"),
     
    (r"const sniffStat\s*=\s*document\.getElementById\('kpi-sniff-status'\);\s*if\s*\(sniffStat\)\s*\{\s*sniffStat\.innerText\s*=\s*(.*?);\s*sniffStat\.className\s*=\s*(.*?);\s*\}",
     r"setText('kpi-sniff-status', \1);\n            const sniffStat = document.getElementById('kpi-sniff-status');\n            if (sniffStat) sniffStat.className = \2;"),

    (r"const txt\s*=\s*document\.getElementById\('statusText'\);\s*if\s*\(pill\s*&&\s*txt\)\s*\{\s*if\s*\(active\)\s*\{\s*pill\.classList\.add\('running'\);\s*txt\.innerText\s*=\s*(.*?);\s*\}\s*else\s*\{\s*pill\.classList\.remove\('running'\);\s*txt\.innerText\s*=\s*(.*?);\s*\}\s*\}",
     r"if (pill) {\n                if (active) { pill.classList.add('running'); setText('statusText', \1); }\n                else { pill.classList.remove('running'); setText('statusText', \2); }\n            }"),

    (r"const kpiTotal\s*=\s*document\.getElementById\('kpi-total'\);\s*if\s*\(kpiTotal\)\s*kpiTotal\.innerText\s*=\s*(.*?);",
     r"setText('kpi-total', \1);"),
     
    (r"const kpiAlerts\s*=\s*document\.getElementById\('kpi-alerts-count'\);\s*if\s*\(kpiAlerts\)\s*kpiAlerts\.innerText\s*=\s*(.*?);",
     r"setText('kpi-alerts-count', \1);"),
     
    (r"const kpiRisk\s*=\s*document\.getElementById\('kpi-risk'\);\s*if\s*\(kpiRisk\)\s*\{\s*kpiRisk\.innerText\s*=\s*(.*?);\s*kpiRisk\.style\.color\s*=\s*(.*?);\s*\}",
     r"setText('kpi-risk', \1);\n            const kpiRisk = document.getElementById('kpi-risk');\n            if (kpiRisk) kpiRisk.style.color = \2;"),

    (r"const riskLabel\s*=\s*document\.getElementById\(\"kpi-risk\"\);\s*if\s*\(riskLabel\)\s*\{\s*riskLabel\.innerText\s*=\s*(.*?);\s*riskLabel\.style\.color\s*=\s*(.*?);\s*if\s*\(alert\.risk\s*>\s*0\.8\)\s*riskLabel\.closest\('\.kpi-card'\)\.classList\.add\('alert-highlight'\);\s*\}",
     r"setText('kpi-risk', \1);\n            const riskLabel = document.getElementById('kpi-risk');\n            if (riskLabel) {\n                riskLabel.style.color = \2;\n                if (alert.risk > 0.8) riskLabel.closest('.kpi-card').classList.add('alert-highlight');\n            }"),

     (r"const el\s*=\s*document\.getElementById\(\"kpi-flows\"\);\s*if\s*\(el\)\s*el\.innerText\s*=\s*(.*?);",
     r"setText('kpi-flows', \1);"),

]

for p, r in patterns:
    text = re.sub(p, r, text)

# Write back
with open(filepath, 'w', encoding='utf-8') as f:
    f.write(text)

print("Done phase 2")
