@echo off
setlocal EnableExtensions
chcp 65001 >nul 2>&1
cd /d "%~dp0"
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
set "PYTHONPATH=%~dp0src;%PYTHONPATH%"

if not exist "%~dp0src\netdoctor" (
    echo ==================================================
    echo [ОШИБКА] Файлы Tako не найдены рядом с run.bat.
    echo Похоже, скрипт запущен прямо из ZIP-архива без распаковки.
    echo Сначала распакуйте архив: клик правой кнопкой -^> "Извлечь все...".
    echo ==================================================
    pause
    exit /b 1
)

set "NEED_INSTALL=0"
if not exist ".venv\Scripts\pythonw.exe" if not exist ".venv\Scripts\netdoctor-gui.exe" set "NEED_INSTALL=1"
if "%NEED_INSTALL%"=="0" (
    if exist ".venv\Scripts\pythonw.exe" (
        ".venv\Scripts\pythonw.exe" -c "import netdoctor, httpx, dns, yaml, pydantic, typer, rich, psutil, cryptography, h2, socksio, fastapi, uvicorn, websockets, webview" >nul 2>&1
    ) else (
        ".venv\Scripts\python.exe" -c "import netdoctor, httpx, dns, yaml, pydantic, typer, rich, psutil, cryptography, h2, socksio, fastapi, uvicorn, websockets, webview" >nul 2>&1
    )
    if errorlevel 1 set "NEED_INSTALL=1"
)
if "%NEED_INSTALL%"=="0" (
    if not exist "bin\winws2.exe" set "NEED_INSTALL=1"
    if not exist "bin\sing-box.exe" set "NEED_INSTALL=1"
)

if "%NEED_INSTALL%"=="1" (
    echo [Tako] Отсутствуют или повреждены зависимости/компоненты — запускаю установку...
    call "%~dp0install.bat" --no-pause
    if errorlevel 1 (
        echo.
        echo [ОШИБКА] Не удалось подготовить окружение Tako.
        echo Проверьте подключение к интернету и права записи, затем повторите запуск.
        pause
        exit /b 1
    )
)

if exist ".venv\Scripts\pythonw.exe" (
    start "" ".venv\Scripts\pythonw.exe" -m netdoctor.ui_v2.launcher %*
) else (
    start "" ".venv\Scripts\netdoctor-gui.exe" %*
)
exit /b 0
