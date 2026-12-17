import json
import matplotlib.pyplot as plt
import pandas as pd
from tabulate import tabulate
import os

def get_db_type(scenario_id):
    if 'mongo' in scenario_id: return 'MongoDB'
    if 'redis' in scenario_id: return 'Redis'
    return 'Other'

def draw_confusion_matrix(ax, tp, tn, fp, fn, show_headers=False):
    data = [[tp, fn], [fp, tn]]
    labels = [["TP (Истина+)", "FN (Ложь-)"], ["FP (Ложь+)", "TN (Истина-)"]]
    colors = [["#90EE90", "#FF6347"], ["#FF6347", "#90EE90"]]

    ax.set_xlim(0, 2)
    ax.set_ylim(0, 2)
    ax.set_xticks([])
    ax.set_yticks([])

    for i in range(2):
        for j in range(2):
            rect = plt.Rectangle((j, 1-i), 1, 1, facecolor=colors[i][j], edgecolor='black', linewidth=1.5)
            ax.add_patch(rect)
            ax.text(j+0.5, 1-i+0.6, str(data[i][j]), ha='center', va='center', fontsize=22, fontweight='bold')
            ax.text(j+0.5, 1-i+0.3, labels[i][j], ha='center', va='center', fontsize=11, fontweight='bold')

    if show_headers:
        ax.text(0.5, 2.02, "Предск: +", ha='center', va='bottom', fontsize=11, fontweight='bold')
        ax.text(1.5, 2.02, "Предск: -", ha='center', va='bottom', fontsize=11, fontweight='bold')

    ax.text(-0.05, 1.5, "Факт: +", ha='right', va='center', fontsize=11, fontweight='bold')
    ax.text(-0.05, 0.5, "Факт: -", ha='right', va='center', fontsize=11, fontweight='bold')

def analyze():
    if not os.path.exists('test_results.json'): return

    with open('test_results.json') as f:
        results = json.load(f)

    db_stats = {}
    db_types = set()
    for cat in ['TP', 'TN', 'FP', 'FN', 'NA']:
        for sid in results.get(cat, []):
            db_types.add(get_db_type(sid.split('/')[-1] if '/' in sid else sid))

    for db in sorted(list(db_types)):
        db_stats[db] = {'TP': 0, 'TN': 0, 'FP': 0, 'FN': 0, 'NA': 0}

    for tp_id in results.get('TP', []): db_stats[get_db_type(tp_id)]['TP'] += 1
    for tn_id in results.get('TN', []): db_stats[get_db_type(tn_id)]['TN'] += 1
    for fp_id in results.get('FP', []): db_stats[get_db_type(fp_id)]['FP'] += 1
    for fn_id in results.get('FN', []): db_stats[get_db_type(fn_id)]['FN'] += 1
    for na_id in results.get('NA', []):
        db_stats[get_db_type(na_id.split('/')[-1] if '/' in na_id else na_id)]['NA'] += 1

    plot_data = []
    rows = []
    for db, s in db_stats.items():
        tp, tn, fp, fn = s['TP'], s['TN'], s['FP'], s['FN']
        total = tp + tn + fp + fn
        acc, prec, rec = (tp+tn)/total if total>0 else 0, tp/(tp+fp) if (tp+fp)>0 else 0, tp/(tp+fn) if (tp+fn)>0 else 0
        rows.append([db, tp, tn, fp, fn, s['NA'], f"{acc:.2f}", f"{prec:.2f}", f"{rec:.2f}"])
        plot_data.append({'DB': db, 'TP': tp, 'TN': tn, 'FP': fp, 'FN': fn, 'Acc': acc, 'Prec': prec, 'Rec': rec})

    print("\n" + tabulate(rows, headers=["DB Type", "TP", "TN", "FP", "FN", "N/A", "Acc", "Prec", "Rec"], tablefmt="grid"))

    if plot_data:
        n_dbs = len(plot_data)
        metrics = ['Accuracy', 'Precision', 'Recall']
        fig = plt.figure(figsize=(20, 6 * n_dbs))

        for i, db_data in enumerate(plot_data):
            fig.text(0.01, 1 - (i + 0.5)/n_dbs, db_data['DB'], fontsize=26, fontweight='bold', rotation=90, va='center')

            for j, m_key in enumerate(['Acc', 'Prec', 'Rec']):
                ax = plt.subplot2grid((n_dbs, 5), (i, j))
                val = db_data[m_key]
                color = ['#4CAF50', '#2196F3', '#9C27B0'][j]
                ax.pie([val, max(0, 1-val)], colors=[color, '#f0f0f0'], startangle=90, wedgeprops={'width': 0.4})
                ax.text(0, 0, f'{val:.2f}', ha='center', va='center', fontsize=32, fontweight='bold')

                if i == 0:
                    ax.set_title(metrics[j], fontsize=14, fontweight='bold', pad=45)

            ax_cm = plt.subplot2grid((n_dbs, 5), (i, 3), colspan=2)
            draw_confusion_matrix(ax_cm, db_data['TP'], db_data['TN'], db_data['FP'], db_data['FN'], show_headers=(i==0))
            if i == 0:
                ax_cm.set_title("Матрица ошибок (Confusion Matrix)", fontsize=14, fontweight='bold', pad=45)

        plt.tight_layout(rect=[0.03, 0.03, 0.97, 0.95])
        plt.savefig('scan_analysis.png', bbox_inches='tight', dpi=120)

if __name__ == '__main__':
    analyze()
