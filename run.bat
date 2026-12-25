@echo off
setlocal EnableExtensions
cd /d "%~dp0"
chcp 65001 >nul 2>&1
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
set "PYTHONPATH=%~dp0src;%PYTHONPATH%"

if not exist "%~dp0src\netdoctor" (
    echo ==================================================
    echo [ОШИБКА] Файлы проекта не найдены!
    echo Похоже, вы запустили run.bat прямо из ZIP-архива без распаковки.
    echo Сначала распакуйте архив: клик правой кнопкой -^> "Извлечь все...".
    echo ==================================================
    pause
    exit /b 1
)

set "NEED_INSTALL=0"
if not exist ".venv\Scripts\pythonw.exe" if not exist ".venv\Scripts\netdoctor-gui.exe" set "NEED_INSTALL=1"
if "%NEED_INSTALL%"=="0" (
    if exist ".venv\Scripts\pythonw.exe" (
        ".venv\Scripts\pythonw.exe" -c "import netdoctor, httpx, dns, yaml, pydantic, typer, rich, psutil, tkinter, cryptography, h2, socksio, fastapi, uvicorn, websockets, webview" >nul 2>&1
    ) else (
        ".venv\Scripts\python.exe" -c "import netdoctor, httpx, dns, yaml, pydantic, typer, rich, psutil, tkinter, cryptography, h2, socksio, fastapi, uvicorn, websockets, webview" >nul 2>&1
    )
    if errorlevel 1 set "NEED_INSTALL=1"
)
if "%NEED_INSTALL%"=="0" (
    if not exist "bin\winws2.exe" set "NEED_INSTALL=1"
    if not exist "bin\sing-box.exe" set "NEED_INSTALL=1"
)

if "%NEED_INSTALL%"=="1" (
    echo Не найдены или повреждены компоненты/зависимости. Запускаю автоматическую установку...
    call "%~dp0install.bat" --no-pause
    if errorlevel 1 (
        echo.
        echo Не удалось завершить подготовку окружения.
        pause
        exit /b 1
    )
)

if exist ".venv\Scripts\pythonw.exe" (
    start "" ".venv\Scripts\pythonw.exe" -m netdoctor.gui %*
) else (
    start "" ".venv\Scripts\netdoctor-gui.exe" %*
)
exit /b 0
