#!/usr/bin/env python3
"""DeskPilot v0.4.0 green-forward palette: WCAG 2.1 contrast verification (light + dark)."""
import sys

def lum(h):
    h = h.lstrip('#'); c = [int(h[i:i+2], 16) / 255 for i in (0, 2, 4)]
    c = [x / 12.92 if x <= 0.04045 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]

def cr(a, b):
    la, lb = lum(a), lum(b); hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)

def blend(fg, bg, a):
    f = [int(fg.lstrip('#')[i:i+2], 16) for i in (0, 2, 4)]
    b = [int(bg.lstrip('#')[i:i+2], 16) for i in (0, 2, 4)]
    return '#' + ''.join('%02X' % round(f[i] * a + b[i] * (1 - a)) for i in range(3))

LIGHT = dict(
    bg='#F4F7F5', surface='#FFFFFF', raised='#FFFFFF', sunken='#E9EFEC',
    rail='#0F2A1F', rail2='#173A2B', railText='#F1F8F4', railMuted='#BFD6C9', railActive='#1F4D38', railAccent='#7EE2AE',
    text='#0F1F18', muted='#46584F', disabled='#5C6A63', disabledBg='#E3E9E6',
    border='#647A6F', borderSoft='#D5DFDA', focus='#0B6B45',
    accent='#0E6B43', accentHover='#0A5636', accentText='#FFFFFF', accentSoft='#E1F2E8',
    online='#0F6A3C', onlineBg='#DFF3E7', degraded='#7A4B00', degradedBg='#FBF0D9',
    offline='#A3201C', offlineBg='#FBE5E3', risk='#8A3410', riskBg='#FBE8DC',
    disabledSt='#4F5D56', disabledStBg='#E6EBE8', unknown='#46584F', unknownBg='#E9EFEC',
    agent='#5B3A86', agentBg='#EEE8F7', dangerBtn='#A3201C', dangerBtnText='#FFFFFF',
    segActive='#FFFFFF',
)
DARK = dict(
    bg='#0B1210', surface='#111A16', raised='#18241E', sunken='#0E1613',
    rail='#08100D', rail2='#173A2B', railText='#E8F3ED', railMuted='#A9C4B6', railActive='#1C3D2E', railAccent='#6FE0A6',
    text='#E8F3ED', muted='#A9BDB3', disabled='#8FA39A', disabledBg='#1B2722',
    border='#6E857A', borderSoft='#26362E', focus='#7BE8B0',
    accent='#6FE0A6', accentHover='#8CEBB9', accentText='#062014', accentSoft='#163526',
    online='#6FE0A6', onlineBg='#12301F', degraded='#F2C46B', degradedBg='#33280F',
    offline='#FFA39C', offlineBg='#3A1A18', risk='#FFB088', riskBg='#3A2216',
    disabledSt='#A9BDB3', disabledStBg='#1B2722', unknown='#A9BDB3', unknownBg='#1B2722',
    agent='#CDB8F5', agentBg='#2A2240', dangerBtn='#FFA39C', dangerBtnText='#2A0B09',
    segActive='#22332B',
)

SURF = ['bg', 'surface', 'raised', 'sunken']
checks = []  # (label, fg, bg, need, kind)
for s in SURF:
    checks += [(f'text on {s}', 'text', s, 4.5, 'text'), (f'muted on {s}', 'muted', s, 4.5, 'text'),
               (f'accent/link on {s}', 'accent', s, 4.5, 'text'), (f'focus ring on {s}', 'focus', s, 3.0, 'ui'),
               (f'control border on {s}', 'border', s, 3.0, 'ui')]
    for st in ['online', 'degraded', 'offline', 'risk', 'agent']:
        checks.append((f'{st} icon/text on {s}', st, s, 4.5, 'text'))
checks += [
    ('accent-text on accent', 'accentText', 'accent', 4.5, 'text'),
    ('accent-text on accent hover', 'accentText', 'accentHover', 4.5, 'text'),
    ('accent on accent-soft (selected chip)', 'accent', 'accentSoft', 4.5, 'text'),
    ('text on accent-soft', 'text', 'accentSoft', 4.5, 'text'),
    ('danger button text on danger button', 'dangerBtnText', 'dangerBtn', 4.5, 'text'),
    ('disabled text on disabled bg', 'disabled', 'disabledBg', 3.0, 'ui'),
]
for st in ['online', 'degraded', 'offline', 'risk', 'disabledSt', 'unknown', 'agent']:
    checks.append((f'badge {st} text on {st} bg', st, st + 'Bg', 4.5, 'text'))
    for s in ['surface', 'bg']:
        checks.append((f'badge {st} bg vs {s} (boundary not required; info)', st + 'Bg', s, 0.0, 'info'))
    checks.append((f'badge {st} border(=text color) vs {st} bg', st, st + 'Bg', 3.0, 'ui'))
for s in ['rail', 'rail2', 'railActive']:
    checks += [(f'rail text on {s}', 'railText', s, 4.5, 'text'), (f'rail muted on {s}', 'railMuted', s, 4.5, 'text'),
               (f'rail accent/icon on {s}', 'railAccent', s, 3.0, 'ui'), (f'rail focus ring on {s}', 'railAccent', s, 3.0, 'ui')]
checks += [('rail active indicator (railAccent) on railActive', 'railAccent', 'railActive', 3.0, 'ui'),
           ('segmented toggle: text on selected segment', 'text', 'segActive', 4.5, 'text'),
           ('segmented toggle: selected icon (accent) on selected segment', 'accent', 'segActive', 3.0, 'ui'),
           ('segmented toggle: border on sunken track', 'border', 'sunken', 3.0, 'ui'),
           ('segmented toggle: muted (unselected) on sunken track', 'muted', 'sunken', 4.5, 'text')]

fails = 0
mins = {'text': [99, ''], 'ui': [99, '']}
rows = []
for mode, T in (('Light', LIGHT), ('Dark', DARK)):
    glass = blend(T['raised'], T['bg'], 0.72)
    extra = [(f'glass composite {glass}: text', T['text'], glass, 4.5, 'text'),
             (f'glass composite {glass}: muted', T['muted'], glass, 4.5, 'text'),
             (f'glass composite {glass}: border', T['border'], glass, 3.0, 'ui')]
    print(f'===== {mode.upper()} =====')
    for label, fg, bg, need, kind in checks + extra:
        fgc = T.get(fg, fg); bgc = T.get(bg, bg)
        r = cr(fgc, bgc)
        ok = r >= need
        if kind != 'info' and not ok: fails += 1
        if kind in mins and r < mins[kind][0]: mins[kind] = [r, f'{mode}: {label}']
        tag = 'info' if kind == 'info' else ('PASS' if ok else 'FAIL')
        line = f'{tag:4} {r:6.2f}  (need {need})  {label}  [{fgc} / {bgc}]'
        print(line); rows.append((mode, label, fgc, bgc, r, need, tag))

print()
print(f'MIN text  {mins["text"][0]:.2f}  {mins["text"][1]}')
print(f'MIN ui    {mins["ui"][0]:.2f}  {mins["ui"][1]}')
print('FAILURES', fails)

# palette distinctness: banned tan/brown/oyster/navy tokens from the previous sheet
BANNED = {'#F6F2E9', '#FFFDF8', '#EFE9DD', '#102A3A', '#163544', '#D9D2C3', '#E6E1D6', '#0B1C27', '#0E2431', '#08161F'}
used = {v.upper() for T in (LIGHT, DARK) for v in T.values() if v.startswith('#')}
hit = sorted(used & BANNED)
print('BANNED tan/brown/navy tokens present:', hit or 'none')
sys.exit(1 if fails or hit else 0)
