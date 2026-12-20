#!/usr/bin/env python3
"""Beacon Hunter: score Zeek conn.log connections for C2-beacon behaviour.

A beacon = malware calling home on a timer. On the wire that looks like:
  many connections to the same place, at a steady rhythm, with same-sized replies.
For every (source -> destination:port) pair this script measures those three
things and gives a 0..1 score. High score = looks like a beacon.
"""
import argparse, json, math, sys
from collections import Counter
import numpy as np
import pandas as pd


def read_zeek(path):
    """Read a Zeek log in either format: TSV (default) or JSON lines."""
    with open(path) as f:
        first = f.readline()
        f.seek(0)
        if first.startswith('{'):                      # JSON format
            return pd.DataFrame([json.loads(l) for l in f if l.strip()])
        fields, rows = None, []
        for line in f:                                 # TSV format
            if line.startswith('#fields'):
                fields = line.rstrip('\n').split('\t')[1:]
            elif line.startswith('#') or not fields:
                continue
            else:
                rows.append(line.rstrip('\n').split('\t'))
        return pd.DataFrame(rows, columns=fields)


def shannon_entropy(s):
    """How random a string looks. Normal domains ~2.5-3.5, random (DGA) ~4+."""
    s = str(s).lower()
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def score_beacons(conn, min_conns=8):
    conn = conn.copy()
    conn['ts'] = pd.to_numeric(conn['ts'], errors='coerce')
    conn['resp_bytes'] = pd.to_numeric(conn['resp_bytes'].replace('-', 0),
                                       errors='coerce').fillna(0)
    out = []
    for (src, dst, dport), g in conn.sort_values('ts').groupby(
            ['id.orig_h', 'id.resp_h', 'id.resp_p']):
        ts = g['ts'].dropna().values
        if len(ts) < min_conns:
            continue
        gaps = np.diff(ts)                             # seconds between connections
        median = np.median(gaps)
        if median <= 0:
            continue
        # jitter = typical wobble around the typical gap, as a fraction of it.
        # Median-based, so one missed check-in does not ruin the score.
        jitter = np.median(np.abs(gaps - median)) / median
        rb = g['resp_bytes'].values
        bytes_cv = rb.std() / rb.mean() if rb.mean() > 0 else 0.0

        regularity  = max(0.0, 1 - jitter)             # 1 = perfect clock
        volume      = min(len(ts) / 50, 1.0)           # 50+ connections = full marks
        consistency = max(0.0, 1 - min(bytes_cv, 1.0)) # 1 = identical replies
        score = 0.6 * regularity + 0.2 * volume + 0.2 * consistency
        out.append(dict(src=src, dst=dst, dport=dport, conns=len(ts),
                        every_s=round(median, 1), jitter=round(jitter, 3),
                        bytes_cv=round(bytes_cv, 3), score=round(score, 3)))
    cols = ['src', 'dst', 'dport', 'conns', 'every_s', 'jitter', 'bytes_cv', 'score']
    if not out:
        return pd.DataFrame(columns=cols)
    return pd.DataFrame(out, columns=cols).sort_values('score', ascending=False)


def plot_gaps(conn, results, path, top=3):
    """Histogram of gaps for the top pairs. A beacon = one tall thin spike."""
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    conn = conn.copy()
    conn['ts'] = pd.to_numeric(conn['ts'], errors='coerce')
    rows = results.head(top)
    fig, axes = plt.subplots(len(rows), 1, figsize=(8, 2.6 * len(rows)), squeeze=False)
    for ax, (_, r) in zip(axes[:, 0], rows.iterrows()):
        m = conn[(conn['id.orig_h'] == r.src) & (conn['id.resp_h'] == r.dst)
                 & (conn['id.resp_p'].astype(str) == str(r.dport))]
        ax.hist(np.diff(np.sort(m['ts'].values)), bins=40)
        ax.set_title(f'{r.src} -> {r.dst}:{r.dport}   score {r.score}', fontsize=10)
        ax.set_xlabel('seconds between connections')
    fig.tight_layout()
    fig.savefig(path, dpi=110)
    print(f'\nSaved gap histogram to {path}')


def main():
    p = argparse.ArgumentParser(description='Score Zeek conn.log for C2 beacons')
    p.add_argument('conn_log', nargs='?', default='conn.log')
    p.add_argument('--min-conns', type=int, default=8, help='ignore pairs with fewer connections')
    p.add_argument('--top', type=int, default=15, help='rows to show')
    p.add_argument('--alert', type=float, default=0.8, help='score that counts as a likely beacon')
    p.add_argument('--dns', help='optional dns.log for the random-domain (DGA) check')
    p.add_argument('--plot', help='save a gap histogram PNG, e.g. --plot gaps.png')
    a = p.parse_args()

    conn = read_zeek(a.conn_log)
    res = score_beacons(conn, a.min_conns)
    pd.set_option('display.width', 160)
    if res.empty:
        print(f'No pair had {a.min_conns}+ connections. Capture longer or lower --min-conns.')
        return 1
    print(res.head(a.top).to_string(index=False))
    hits = res[res.score >= a.alert]
    print(f'\n{len(hits)} likely beacon(s) at score >= {a.alert}')
    for _, r in hits.iterrows():
        print(f'  BEACON? {r.src} -> {r.dst}:{r.dport}  every ~{r.every_s}s, '
              f'jitter {r.jitter}, {r.conns} connections')
    if a.dns:
        dns = read_zeek(a.dns)
        dns['entropy'] = dns['query'].map(shannon_entropy)
        print('\nMost random-looking domains (possible DGA):')
        print(dns.drop_duplicates('query').sort_values('entropy', ascending=False)
              [['query', 'entropy']].head(10).to_string(index=False))
    if a.plot:
        plot_gaps(conn, res, a.plot)
    return 0


if __name__ == '__main__':
    sys.exit(main())
