import re
import os

filepath = 'c:/Users/kiran/OneDrive/Documents/Anti-Gravity/Dashboard_new/frontend/js/main.js'

with open(filepath, 'r', encoding='utf-8') as f:
    text = f.read()

# Add setText function at the top if missing
func_def = """    function setText(id, value) {
        const el = document.getElementById(id);
        if (el) el.innerText = value;
    }"""

if 'function setText(id, value)' not in text:
    text = re.sub(
        r"(document\.addEventListener\('DOMContentLoaded',\s*\(\)\s*=>\s*\{)",
        r"\1\n" + func_def,
        text,
        count=1
    )

# The pattern could be:
# const something = document.getElementById('ID');
# if (something) something.innerText = value;

# Alternatively, wait, the user showed 3 specific replacements:
# setText("kpi-total", totalPackets);
# setText("meta-latency", latency + "ms");
# setText("kpi-pps", packetCounter);

text = re.sub(
    r"const ([a-zA-Z0-9_]+)\s*=\s*document\.getElementById\((['\"])([^'\"]+)\2\);\s*if\s*\(\1\)\s*(?:\{\s*)?\1\.innerText\s*=\s*([^;]+?);\s*(?:\})?",
    r"setText('\3', \4);",
    text
)

# And similarly for latency which has a comment & intermediate logic:
# const metaLatency = document.getElementById('meta-latency');
# if (metaLatency) {
#    const latency = ...
#    metaLatency.innerText = ...
# }
text = re.sub(
    r"const metaLatency\s*=\s*document\.getElementById\('meta-latency'\);\s*if\s*\(metaLatency\)\s*\{\s*// Simulated processing latency \(1-2ms jitter for UI responsiveness\)\s*const latency\s*=\s*Math\.floor\(Math\.random\(\)\s*\*\s*2\)\s*\+\s*1;\s*metaLatency\.innerText\s*=\s*latency \+ \"ms\";\s*\}",
    r"""// Simulated processing latency (1-2ms jitter for UI responsiveness)
            const latency = Math.floor(Math.random() * 2) + 1;
            setText('meta-latency', latency + "ms");""",
    text
)

# Replace specific highlighted lines individually if regex didn't catch them precisely:
text = re.sub(
    r"const ppsEl = document\.getElementById\('kpi-pps'\);\s*if \(ppsEl\) ppsEl\.innerText = packetCounter;",
    r"setText('kpi-pps', packetCounter);",
    text
)

text = re.sub(
    r"const el = document\.getElementById\('kpi-total'\);\s*if \(el\) el\.innerText = totalPackets\.toLocaleString\(\);",
    r"setText('kpi-total', totalPackets.toLocaleString());",
    text
)

# Replace remaining patterns like `if (el) el.innerText = "0"` where `el` was defined right before
# We already handled basic ones with the first regex.

with open(filepath, 'w', encoding='utf-8') as f:
    f.write(text)
print("Done")
