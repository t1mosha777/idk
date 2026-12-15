@echo off
chcp 65001 >nul
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [setup] Создаю виртуальное окружение...
    python -m venv .venv || exit /b 1
    echo [setup] Устанавливаю зависимости...
    ".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r requirements.txt || exit /b 1
)

if not exist "data\vector.db" (
    echo [setup] Заполняю базу тестовыми данными...
    ".venv\Scripts\python.exe" manage.py seed || exit /b 1
)

echo [run] Откройте http://127.0.0.1:5000/  (админ-панель: /admin)
".venv\Scripts\python.exe" app.py
