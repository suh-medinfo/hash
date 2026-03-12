#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
匿名加工情報作成ツール
- 個人情報保護法 匿名加工情報ガイドライン準拠
- 医療情報システムの安全管理に関するガイドライン 6.0 準拠

加工基準（個人情報保護法施行規則第19条）:
  第1号: 特定の個人を識別することができる記述等の全部又は一部の削除・置換
  第2号: 個人識別符号の全部の削除・置換
  第3号: 情報と他の情報とを連結する符号の削除・置換
  第4号: 特異な記述等の削除
  第5号: 個人情報データベース等の性質を踏まえたその他の措置
"""

import os
import sys
import time
import threading
import hashlib
import secrets
import json
import re
import sqlite3
import getpass
from datetime import datetime

import numpy as np
import pandas as pd
from tkinter import Tk, Toplevel, messagebox, filedialog, IntVar, StringVar, Canvas
from tkinter import ttk
import tkinter.scrolledtext as scrolledtext
import win32gui, win32con
import subprocess

# ---------------------------
# 設定
# ---------------------------
WINDOW_WIDTH = 720
WINDOW_HEIGHT = 620
HELP_FRAME_WIDTH = int(WINDOW_WIDTH - 30)
HELP_FRAME_HEIGHT = int(WINDOW_HEIGHT * 0.68)
DIALOG_WIDTH = 400
DIALOG_HEIGHT = 800
DIALOG_POS_X = 300
DIALOG_POS_Y = 200
DIALOG_TITLE = '匿名加工するファイルを選択してください'

# ログDB設定（アプリと同じフォルダに保存）
LOG_DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           'anonymize_log.db')

# 加工操作の定義
ACTIONS = {
    0: 'なし',
    1: '匿名化(ランダムID)',
    2: '削除',
    3: 'マスク(k-匿名性)',
    4: '日付丸め(年月)',
    5: '日付丸め(年のみ)',
    6: '年齢範囲化(5歳刻み)',
    7: '年齢範囲化(10歳刻み)',
    8: '住所一般化(都道府県)',
}

# 都道府県リスト（住所一般化用）
PREFECTURES = [
    '北海道', '青森県', '岩手県', '宮城県', '秋田県', '山形県', '福島県',
    '茨城県', '栃木県', '群馬県', '埼玉県', '千葉県', '東京都', '神奈川県',
    '新潟県', '富山県', '石川県', '福井県', '山梨県', '長野県', '岐阜県',
    '静岡県', '愛知県', '三重県', '滋賀県', '京都府', '大阪府', '兵庫県',
    '奈良県', '和歌山県', '鳥取県', '島根県', '岡山県', '広島県', '山口県',
    '徳島県', '香川県', '愛媛県', '高知県', '福岡県', '佐賀県', '長崎県',
    '熊本県', '大分県', '宮崎県', '鹿児島県', '沖縄県',
]

# ---------------------------
# SQLite ログデータベース
# ---------------------------
def init_log_db(db_path=LOG_DB_PATH):
    """ログDBを初期化する。テーブルが存在しなければ作成。"""
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute('''
        CREATE TABLE IF NOT EXISTS processing_log (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            processing_time TEXT    NOT NULL,
            operator        TEXT    NOT NULL,
            source_file     TEXT    NOT NULL,
            source_path     TEXT    NOT NULL,
            output_file     TEXT    NOT NULL,
            output_path     TEXT    NOT NULL,
            row_count       INTEGER NOT NULL,
            k_value         INTEGER NOT NULL,
            k_anon_satisfied TEXT,
            k_anon_min_group INTEGER,
            k_anon_violations INTEGER,
            quasi_identifiers TEXT,
            note            TEXT
        )
    ''')
    cur.execute('''
        CREATE TABLE IF NOT EXISTS column_detail (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            log_id          INTEGER NOT NULL,
            column_name     TEXT    NOT NULL,
            action_id       INTEGER NOT NULL,
            action_name     TEXT    NOT NULL,
            legal_basis     TEXT,
            FOREIGN KEY (log_id) REFERENCES processing_log(id)
        )
    ''')
    conn.commit()
    conn.close()


def save_log_to_db(source_file, source_path, output_file, output_path,
                   row_count, k_value, columns, actions,
                   k_anon_result=None, db_path=LOG_DB_PATH):
    """処理ログをSQLiteデータベースに保存する。
    戻り値: 挿入されたlog_id
    """
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()

    operator = getpass.getuser()
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    k_satisfied = None
    k_min_group = None
    k_violations = None
    quasi_ids_str = None
    if k_anon_result:
        k_satisfied = k_anon_result.get('判定')
        k_min_group = k_anon_result.get('最小グループサイズ')
        k_violations = k_anon_result.get('違反グループ数')
        quasi_ids = k_anon_result.get('準識別子', [])
        quasi_ids_str = ', '.join(quasi_ids) if quasi_ids else None

    cur.execute('''
        INSERT INTO processing_log
            (processing_time, operator, source_file, source_path,
             output_file, output_path, row_count, k_value,
             k_anon_satisfied, k_anon_min_group, k_anon_violations,
             quasi_identifiers)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (now, operator, source_file, source_path,
          output_file, output_path, row_count, k_value,
          k_satisfied, k_min_group, k_violations, quasi_ids_str))

    log_id = cur.lastrowid

    for col, action_id in zip(columns, actions):
        cur.execute('''
            INSERT INTO column_detail
                (log_id, column_name, action_id, action_name, legal_basis)
            VALUES (?, ?, ?, ?, ?)
        ''', (log_id, col, action_id,
              ACTIONS.get(action_id, '不明'),
              _get_legal_basis(action_id)))

    conn.commit()
    conn.close()
    return log_id


# ---------------------------
# ヘルプ表示
# ---------------------------
def show_help():
    help_text = (
        "匿名加工情報作成ツール\n"
        "（個人情報保護法・医療情報ガイドライン6.0 準拠）\n\n"
        "【操作手順】\n"
        "1. ファイルを選択（Excel/CSV）\n"
        "2. マスク閾値 k を指定（k-匿名性の基準値）\n"
        "3. 各列に対して加工方法を選択\n"
        "4. [実行] で処理開始\n"
        "5. 完了後、加工済みファイルと処理記録が保存されます\n\n"
        "【加工方法の説明】\n"
        "・なし: 加工せずそのまま出力\n"
        "・匿名化(ランダムID): ファイル内で一貫したランダムIDに置換\n"
        "  → 氏名・患者ID等の識別子に使用（第1号・第3号基準）\n"
        "・削除: 列全体を削除\n"
        "  → 不要な個人情報の完全除去（第1号・第2号基準）\n"
        "・マスク(k-匿名性): k件未満の希少値を「_RARE_」に置換\n"
        "  → 特異な記述の抑制（第4号基準）\n"
        "・日付丸め(年月): 日付を年月のみに丸め\n"
        "  → 生年月日・診療日等の一般化（第1号基準）\n"
        "・日付丸め(年のみ): 日付を年のみに丸め\n"
        "  → より強い日付の一般化\n"
        "・年齢範囲化(5歳/10歳刻み): 年齢を範囲で表示\n"
        "  → 年齢の一般化（医療情報GL推奨）\n"
        "・住所一般化(都道府県): 住所を都道府県のみに変換\n"
        "  → 住所の一般化（第1号基準）\n\n"
        "【処理記録について】\n"
        "個人情報保護法第43条に基づき、加工方法等の情報を\n"
        "JSONファイル及びSQLiteデータベースに自動保存します。\n"
        "（DB: アプリフォルダ内 anonymize_log.db）\n"
        "処理者名・日時・加工内容が記録されます。\n"
        "この記録は安全に管理してください。"
    )
    temp = Tk()
    temp.iconify()
    messagebox.showinfo("ヘルプ", help_text)
    temp.destroy()

# ---------------------------
# データ加工関数
# ---------------------------
def randomize_values(series):
    """ファイル内だけで一貫性を保つ非可逆ランダムIDを付与。
    同じ値は同じ乱数IDになるが、ファイル外では再現不能。
    （個人情報保護法施行規則第19条第1号・第3号対応）
    """
    mapping = {}
    def _map(v):
        try:
            is_nan = pd.isna(v)
        except Exception:
            is_nan = False
        if is_nan:
            return v
        if v not in mapping:
            mapping[v] = secrets.token_hex(16)
        return mapping[v]
    return series.apply(_map)


def mask_values(series, k):
    """k-匿名性に基づくマスキング。
    出現回数がk未満の値を「_RARE_」に置換。
    （個人情報保護法施行規則第19条第4号対応）
    """
    counts = series.value_counts()
    rare = set(counts[counts < k].index)
    return series.apply(lambda x: "_RARE_" if x in rare else x)


def round_date_to_month(series):
    """日付を年月に丸める（日を01に固定）。
    （医療情報ガイドライン6.0 推奨の日付一般化）
    """
    def _round(v):
        try:
            if pd.isna(v):
                return v
        except Exception:
            pass
        try:
            dt = pd.to_datetime(v)
            return dt.strftime('%Y-%m')
        except Exception:
            return v
    return series.apply(_round)


def round_date_to_year(series):
    """日付を年のみに丸める。"""
    def _round(v):
        try:
            if pd.isna(v):
                return v
        except Exception:
            pass
        try:
            dt = pd.to_datetime(v)
            return dt.strftime('%Y')
        except Exception:
            return v
    return series.apply(_round)


def age_range(series, step=5):
    """年齢を範囲に変換（例: 5歳刻み → 30-34）。
    （医療情報ガイドライン6.0 推奨の年齢一般化）
    90歳以上は「90+」にまとめる（トップコーディング）。
    """
    def _range(v):
        try:
            if pd.isna(v):
                return v
        except Exception:
            pass
        try:
            age = int(float(v))
        except (ValueError, TypeError):
            return v
        if age < 0:
            return v
        if age >= 90:
            return '90+'
        lower = (age // step) * step
        upper = lower + step - 1
        return f'{lower}-{upper}'
    return series.apply(_range)


def generalize_address(series):
    """住所を都道府県レベルに一般化。
    （個人情報保護法施行規則第19条第1号対応）
    """
    def _gen(v):
        try:
            if pd.isna(v):
                return v
        except Exception:
            pass
        s = str(v)
        for pref in PREFECTURES:
            if s.startswith(pref):
                return pref
        # 都道府県が見つからない場合はそのまま返す
        return v
    return series.apply(_gen)


# ---------------------------
# k-匿名性チェック
# ---------------------------
def check_k_anonymity(df, quasi_identifiers, k):
    """準識別子の組み合わせでk-匿名性を検証。
    各グループのレコード数がk以上であるかチェック。
    """
    if not quasi_identifiers:
        return True, 0, 0
    if df.empty:
        return True, 0, 0
    grouped = df.groupby(quasi_identifiers, dropna=False).size()
    if grouped.empty:
        return True, 0, 0
    min_count = grouped.min()
    violations = (grouped < k).sum()
    return min_count >= k, int(min_count), int(violations)


# ---------------------------
# 処理記録の保存（個人情報保護法第43条対応）
# ---------------------------
def save_processing_log(filepath, source_file, columns, actions, k_value,
                        row_count, k_anon_result=None):
    """加工方法等情報を記録・保存する。
    個人情報保護法第43条（加工方法等情報の安全管理措置）に基づく。
    """
    log = {
        '処理日時': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        '準拠基準': [
            '個人情報の保護に関する法律（匿名加工情報）',
            '個人情報保護委員会 匿名加工情報に関するガイドライン',
            '医療情報システムの安全管理に関するガイドライン 第6.0版',
        ],
        '元ファイル': os.path.basename(source_file),
        '出力ファイル': os.path.basename(filepath),
        'レコード数': row_count,
        'マスク閾値k': k_value,
        '列別加工内容': [],
    }
    for col, action_id in zip(columns, actions):
        log['列別加工内容'].append({
            '列名': col,
            '加工方法': ACTIONS.get(action_id, '不明'),
            '対応基準': _get_legal_basis(action_id),
        })
    if k_anon_result is not None:
        log['k匿名性チェック'] = k_anon_result

    log_path = filepath.rsplit('.', 1)[0] + '_処理記録.json'
    with open(log_path, 'w', encoding='utf-8') as f:
        json.dump(log, f, ensure_ascii=False, indent=2)

    # SQLiteデータベースにもログを保存
    log_id = save_log_to_db(
        source_file=os.path.basename(source_file),
        source_path=source_file,
        output_file=os.path.basename(filepath),
        output_path=filepath,
        row_count=row_count,
        k_value=k_value,
        columns=columns,
        actions=actions,
        k_anon_result=k_anon_result,
    )
    log['DB_log_id'] = log_id

    return log_path


def _get_legal_basis(action_id):
    """各加工方法が対応する法的根拠を返す。"""
    bases = {
        0: '-',
        1: '施行規則第19条第1号（識別記述の置換）、第3号（連結符号の置換）',
        2: '施行規則第19条第1号（識別記述の削除）、第2号（個人識別符号の削除）',
        3: '施行規則第19条第4号（特異な記述の削除）',
        4: '施行規則第19条第1号（識別記述の一般化）/ 医療情報GL6.0',
        5: '施行規則第19条第1号（識別記述の一般化）/ 医療情報GL6.0',
        6: '施行規則第19条第1号（識別記述の一般化）/ 医療情報GL6.0',
        7: '施行規則第19条第1号（識別記述の一般化）/ 医療情報GL6.0',
        8: '施行規則第19条第1号（識別記述の一般化）',
    }
    return bases.get(action_id, '-')


# ---------------------------
# ファイル選択ダイアログ
# ---------------------------
def select_file(initial_dir):
    parent = Tk()
    parent.iconify()
    def move_dialog():
        for _ in range(50):
            time.sleep(0.05)
            hwnd = win32gui.FindWindow(None, DIALOG_TITLE)
            if hwnd:
                win32gui.MoveWindow(hwnd, DIALOG_POS_X, DIALOG_POS_Y,
                                    DIALOG_WIDTH, DIALOG_HEIGHT, True)
                break
    threading.Thread(target=move_dialog, daemon=True).start()
    path = filedialog.askopenfilename(
        parent=parent,
        title=DIALOG_TITLE,
        initialdir=initial_dir,
        filetypes=[('Excel/CSV', '*.xlsx *.csv')]
    )
    parent.destroy()
    return path


# ---------------------------
# メイン処理
# ---------------------------
if __name__ == '__main__':
    # ログDBを初期化（テーブルがなければ作成）
    init_log_db()
    initial_dir = r"E:\\"

    while True:
        t_file = select_file(initial_dir)
        if not t_file:
            sys.exit()
        elif t_file == "":
            sys.exit()
        initial_dir = os.path.dirname(t_file)

        # ファイル読み込み中ダイアログ
        loading = Tk()
        loading.title('読み込み中')
        loading.geometry('300x100+400+300')
        ttk.Label(loading, text='ファイルを読み込んでいます…').pack(
            expand=True, padx=20, pady=20)
        loading.attributes('-topmost', True)
        loading.update()
        ext = os.path.splitext(t_file)[1].lower()
        df = pd.read_excel(t_file) if ext == '.xlsx' else pd.read_csv(
            t_file, encoding='cp932')
        cols = df.columns.tolist()
        loading.destroy()

        # 設定画面
        root = Tk()
        root.title('匿名加工情報 作成ツール（ガイドライン準拠）')
        root.protocol('WM_DELETE_WINDOW', lambda: sys.exit(0))
        root.geometry(f'{WINDOW_WIDTH}x{WINDOW_HEIGHT}+200+200')
        root.attributes('-topmost', True)
        root.resizable(True, True)

        # ファイル名と件数表示
        info_frame = ttk.Frame(root)
        info_frame.pack(fill='x', padx=10, pady=2)
        ttk.Label(info_frame,
                  text=f'ファイル: {os.path.basename(t_file)}　'
                       f'（{len(df)}件）').pack(side='left')

        # マスク閾値
        frame_k = ttk.Frame(root)
        frame_k.pack(fill='x', padx=10)
        ttk.Label(frame_k, text='マスク閾値 k（k-匿名性基準）:').pack(side='left')
        k_var = IntVar(value=5)
        ttk.Entry(frame_k, textvariable=k_var, width=5).pack(side='left', padx=5)

        # 列操作選択フレーム
        frame = ttk.LabelFrame(
            root,
            text='列別加工方法の選択（個人情報保護法施行規則第19条 各号対応）'
        )
        frame.place(x=10, y=65, width=HELP_FRAME_WIDTH, height=HELP_FRAME_HEIGHT)
        canvas = Canvas(frame)
        scrollbar = ttk.Scrollbar(frame, orient='vertical', command=canvas.yview)
        inner = ttk.Frame(canvas)
        inner.bind('<Configure>',
                   lambda e: canvas.configure(scrollregion=canvas.bbox('all')))
        canvas.create_window((0, 0), window=inner, anchor='nw')
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.bind_all('<MouseWheel>',
                        lambda e: canvas.yview_scroll(
                            int(-1 * (e.delta / 120)), 'units'))
        canvas.pack(side='left', fill='both', expand=True)
        scrollbar.pack(side='right', fill='y')

        # ヘッダ行
        headers = ['列名', 'なし', 'ランダムID', '削除', 'マスク',
                   '日付→年月', '日付→年', '年齢5歳', '年齢10歳', '住所→県']
        for ci, h in enumerate(headers):
            ttk.Label(inner, text=h, font=('', 8, 'bold')).grid(
                row=0, column=ci, sticky='w', padx=2)

        action_vars = []
        for idx, name in enumerate(cols):
            row = idx + 1
            ttk.Label(inner, text=f'{idx} {name}', width=20,
                      anchor='w').grid(row=row, column=0, sticky='w')
            var = IntVar(value=0)
            for val in range(9):
                ttk.Radiobutton(inner, text='', variable=var,
                                value=val).grid(row=row, column=val + 1)
            action_vars.append(var)

        # ボタンフレーム
        res = {'btn': None}

        def on_click(label):
            root.withdraw()
            # 処理中ダイアログ
            proc = Tk()
            proc.title('匿名加工処理中')
            proc.geometry('350x100+400+300')
            ttk.Label(proc,
                      text='匿名加工処理中…しばらくお待ちください').pack(
                expand=True, padx=20, pady=20)
            proc.attributes('-topmost', True)
            proc.update()

            # データ加工
            k = k_var.get()
            dr = df.copy()
            action_list = []
            quasi_ids = []  # k-匿名性チェック用の準識別子

            for idx, var in enumerate(action_vars):
                action = var.get()
                action_list.append(action)
                col = cols[idx]
                if action == 0:
                    # 加工なし → 準識別子候補として記録
                    quasi_ids.append(col)
                elif action == 1:
                    dr[col] = randomize_values(dr[col])
                elif action == 2:
                    dr[col] = np.nan
                elif action == 3:
                    dr[col] = mask_values(dr[col], k)
                    quasi_ids.append(col)
                elif action == 4:
                    dr[col] = round_date_to_month(dr[col])
                    quasi_ids.append(col)
                elif action == 5:
                    dr[col] = round_date_to_year(dr[col])
                    quasi_ids.append(col)
                elif action == 6:
                    dr[col] = age_range(dr[col], step=5)
                    quasi_ids.append(col)
                elif action == 7:
                    dr[col] = age_range(dr[col], step=10)
                    quasi_ids.append(col)
                elif action == 8:
                    dr[col] = generalize_address(dr[col])
                    quasi_ids.append(col)

            # k-匿名性チェック
            k_anon_result = None
            if quasi_ids:
                satisfied, min_count, violations = check_k_anonymity(
                    dr, quasi_ids, k)
                k_anon_result = {
                    '準識別子': quasi_ids,
                    'k値': k,
                    '最小グループサイズ': min_count,
                    '違反グループ数': violations,
                    '判定': 'OK' if satisfied else 'NG（要確認）',
                }

            # 保存
            base = os.path.splitext(os.path.basename(t_file))[0]
            if ext == '.xlsx':
                out = os.path.join(initial_dir, f"{base}_匿名加工.xlsx")
                dr.to_excel(out, index=False)
            else:
                out = os.path.join(initial_dir, f"{base}_匿名加工.csv")
                dr.to_csv(out, encoding='cp932', index=False)

            # 処理記録の保存
            log_path = save_processing_log(
                out, t_file, cols, action_list, k, len(df), k_anon_result)

            proc.destroy()
            os.startfile(initial_dir)

            # 結果メッセージ
            msg = f'匿名加工ファイルを保存しました\n{out}\n\n処理記録:\n{log_path}'
            if k_anon_result:
                msg += (f"\n\n【k-匿名性チェック】\n"
                        f"k={k}, 最小グループ={k_anon_result['最小グループサイズ']}, "
                        f"違反={k_anon_result['違反グループ数']}, "
                        f"判定={k_anon_result['判定']}")

            if messagebox.askyesno('完了', msg + '\n\n別のファイルも匿名加工しますか？'):
                res['btn'] = '次へ'
            else:
                res['btn'] = 'END'
            root.quit()

        btn_frame = ttk.Frame(root)
        btn_frame.place(
            x=10,
            y=70 + HELP_FRAME_HEIGHT,
            width=WINDOW_WIDTH - 20,
            height=40
        )
        ttk.Button(btn_frame, text='実行',
                   command=lambda: on_click('実行')).pack(side='left', padx=5)

        def next_file():
            root.destroy()
            res['btn'] = '次へ'
        ttk.Button(btn_frame, text='別のファイルを選択',
                   command=next_file).pack(side='left', padx=5)
        ttk.Button(btn_frame, text='END',
                   command=lambda: sys.exit(0)).pack(side='left', padx=5)
        ttk.Button(btn_frame, text='ヘルプ',
                   command=show_help).pack(side='left', padx=5)

        root.mainloop()

        if res['btn'] == 'END':
            break
        if res['btn'] == '次へ':
            continue

    sys.exit()
