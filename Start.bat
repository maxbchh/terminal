@echo off
chcp 65001 >nul
color 0F
cd /d "D:\Terminal"

if exist "D:\RTS\.venv\Scripts\python.exe" (
    "D:\RTS\.venv\Scripts\python.exe" "main.py"
) else (
    python "main.py"
)

if errorlevel 1 (
    echo.
    echo ОШИБКА ЗАПУСКА. Нажмите любую клавишу...
    pause >nul
)