@echo off
cd /d %~dp0
set PYTHONUNBUFFERED=1
python -c "import forge, scraper, sqli, xss, ui" || (echo missing module & pause & exit /b 1)
python app.py
pause