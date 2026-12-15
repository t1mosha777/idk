#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")"

if [ ! -d .venv ]; then
  python3 -m venv .venv
  . .venv/bin/activate
  pip install --disable-pip-version-check -r requirements.txt
else
  . .venv/bin/activate
fi

if [ ! -f data/vector.db ]; then
  python manage.py seed
fi

echo "[run] http://127.0.0.1:5000/  (админ-панель: /admin)"
python app.py
