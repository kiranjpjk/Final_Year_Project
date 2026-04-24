import re
filepath = 'c:/Users/kiran/OneDrive/Documents/Anti-Gravity/Dashboard_new/frontend/js/main.js'
with open(filepath, 'r', encoding='utf-8') as f:
    lines = f.readlines()

for i, l in enumerate(lines):
    if 'innerText =' in l:
        print(f"{i+1}: {l.strip()}")
