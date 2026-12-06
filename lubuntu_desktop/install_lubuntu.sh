#!/usr/bin/env bash
set -euo pipefail

# Installer for secp256k1 Research & Recovery Lab on Lubuntu / Ubuntu 22.04+
APP_DIR="${HOME}/.local/opt/secp256k1-lab"
BIN_DIR="${HOME}/.local/bin"
DESKTOP_DIR="${HOME}/.local/share/applications"
USER_DESKTOP="${HOME}/Desktop"

echo "[1/5] Перевірка системних пакетів для Lubuntu (Python 3, g++, GMP)..."
if command -v apt-get >/dev/null 2>&1; then
  sudo apt-get update -y
  sudo apt-get install -y python3 python3-venv python3-pip g++ libgmp-dev libsecp256k1-dev sqlite3
fi

echo "[2/5] Копіювання модулів лабораторії у ${APP_DIR}..."
mkdir -p "${APP_DIR}" "${BIN_DIR}" "${DESKTOP_DIR}"
cp -r "$(dirname "$0")"/* "${APP_DIR}/"

echo "[3/5] Налаштування віртуального середовища Python та PySide6..."
python3 -m venv "${APP_DIR}/venv"
"${APP_DIR}/venv/bin/pip" install --upgrade pip
"${APP_DIR}/venv/bin/pip" install PySide6 matplotlib gmpy2 || "${APP_DIR}/venv/bin/pip" install PySide6 matplotlib

echo "[4/5] Компіляція C++17 математичного модуля fast_ec..."
g++ -O3 -std=c++17 "${APP_DIR}/cpp/fast_ec.cpp" -o "${APP_DIR}/cpp/fast_ec"
"${APP_DIR}/cpp/fast_ec"

echo "[5/5] Запуск автоматичних тестів та встановлення Desktop Launcher..."
"${APP_DIR}/venv/bin/python" -m unittest discover -s "${APP_DIR}/tests" -v

cat > "${BIN_DIR}/secp256k1-lab" <<EOF
#!/usr/bin/env bash
exec "${APP_DIR}/venv/bin/python" "${APP_DIR}/gui_app.py" "\$@"
EOF
chmod +x "${BIN_DIR}/secp256k1-lab"

sed "s|EXEC_PATH_PLACEHOLDER|${BIN_DIR}/secp256k1-lab|g" "${APP_DIR}/secp256k1-lab.desktop" > "${DESKTOP_DIR}/secp256k1-lab.desktop"
chmod +x "${DESKTOP_DIR}/secp256k1-lab.desktop"

if [ -d "${USER_DESKTOP}" ]; then
  cp "${DESKTOP_DIR}/secp256k1-lab.desktop" "${USER_DESKTOP}/secp256k1-lab.desktop"
  chmod +x "${USER_DESKTOP}/secp256k1-lab.desktop"
fi

echo "Інсталяцію завершено. Запускайте через меню програм або ${BIN_DIR}/secp256k1-lab"
