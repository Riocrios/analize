"""
secp256k1 Research & Recovery Lab — Lubuntu Desktop GUI (PySide6 + SQLite + Matplotlib)
"""

from __future__ import annotations
import sqlite3
import sys
from pathlib import Path

from PySide6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QPushButton,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from core_secp256k1 import (
    G,
    N,
    P,
    Point,
    is_on_curve,
    parse_public_key,
    scalar_mul,
    serialize_compressed,
    verify_group_order,
)
from algorithms import solve_bsgs, solve_pollard_kangaroo


class LabWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("secp256k1 Research & Recovery Lab")
        self.resize(1240, 820)
        self.setStyleSheet(
            """
            QMainWindow, QWidget { background-color: #07090E; color: #E2E8F0; font-family: 'IBM Plex Sans', sans-serif; }
            QTabWidget::pane { border: 1px solid #1E293B; background: #0E131D; }
            QTabBar::tab { background: #0B0F18; color: #94A3B8; padding: 8px 14px; border: 1px solid #1E293B; }
            QTabBar::tab:selected { background: #0E131D; color: #22D3EE; border-bottom: 2px solid #06B6D4; }
            QLineEdit, QTextEdit { background: #07090E; border: 1px solid #334155; padding: 6px; font-family: 'JetBrains Mono', monospace; }
            QPushButton { background: #0891B2; color: #041016; font-weight: 600; padding: 7px 14px; border-radius: 4px; }
            QPushButton:hover { background: #06B6D4; }
            """
        )

        self.db_path = Path.home() / ".local" / "share" / "secp256k1-lab" / "lab.db"
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path))
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS logs (id INTEGER PRIMARY KEY AUTOINCREMENT, ts DATETIME DEFAULT CURRENT_TIMESTAMP, msg TEXT)"
        )
        self.conn.commit()

        tabs = QTabWidget()
        for name in (
            "DASHBOARD",
            "ADDRESS ANALYZER",
            "PUBLIC KEY ANALYZER",
            "COORDINATE ANALYZER",
            "SECP256K1 MATHEMATICS",
            "ALGORITHM LAB",
            "RESEARCH ENGINE",
            "BENCHMARKS",
            "RESULTS",
            "SETTINGS",
        ):
            if name == "PUBLIC KEY ANALYZER":
                tabs.addTab(self._build_pubkey_tab(), name)
            elif name == "ALGORITHM LAB":
                tabs.addTab(self._build_algo_tab(), name)
            else:
                tabs.addTab(self._build_info_tab(name), name)

        self.setCentralWidget(tabs)

    def _build_pubkey_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        inp = QLineEdit(serialize_compressed(G))
        btn = QPushButton("VALIDATE POINT")
        out = QTextEdit()
        out.setReadOnly(True)

        def run():
            try:
                pt = parse_public_key(inp.text())
                valid = verify_group_order(pt)
                out.setPlainText(
                    f"Валідна точка: {valid}\nX = 0x{pt.x:064x}\nY = 0x{pt.y:064x}\nCompressed = {serialize_compressed(pt)}"
                )
            except Exception as exc:
                out.setPlainText(f"Помилка: {exc}")

        btn.clicked.connect(run)
        row = QHBoxLayout()
        row.addWidget(inp)
        row.addWidget(btn)
        layout.addLayout(row)
        layout.addWidget(out)
        return w

    def _build_algo_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        btn = QPushButton("Запустити контрольний BSGS + Kangaroo (k=131077)")
        out = QTextEdit()
        out.setReadOnly(True)

        def run():
            q = scalar_mul(131077, G)
            k1, ops1, ms1 = solve_bsgs(q, 100_000, 165_536)
            k2, ops2, ms2 = solve_pollard_kangaroo(q, 120_000, 140_000, dp_bits=2)
            out.setPlainText(
                f"BSGS: k={k1}, ops={ops1}, {ms1:.2f} ms\nKangaroo (DP=2): k={k2}, ops={ops2}, {ms2:.2f} ms"
            )

        btn.clicked.connect(run)
        layout.addWidget(btn)
        layout.addWidget(out)
        return w

    def _build_info_tab(self, title: str) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        lbl = QLabel(
            f"{title}\n\n"
            f"p = 0x{P:064x}\n"
            f"n = 0x{N:064x}\n"
            f"G on curve: {is_on_curve(G)}"
        )
        layout.addWidget(lbl)
        return w


def main() -> int:
    app = QApplication(sys.argv)
    win = LabWindow()
    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
