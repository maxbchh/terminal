@echo off
chcp 65001 >nul
color 0F
cd /d "%~dp0"

if exist "%~dp0.venv\Scripts\python.exe" (
    "%~dp0.venv\Scripts\python.exe" "%~dp0main.py"
) else if exist "D:\RTS\.venv\Scripts\python.exe" (
    "D:\RTS\.venv\Scripts\python.exe" "%~dp0main.py"
) else (
    python "%~dp0main.py"
)

if errorlevel 1 (
    echo.
    echo ОШИБКА ЗАПУСКА. Нажмите любую клавишу...
    pause >nul
)