@echo off
echo =======================================
echo   FraudShield - Fraud Link Detector
echo   BE Third Year Project
echo =======================================
echo.

REM Check Python
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python install kara: https://python.org
    pause
    exit
)

REM Install Flask
echo Installing Flask...
pip install flask --quiet

echo.
echo Starting server...
echo Browser madhe ughda: http://localhost:5000
echo.
echo Band karayla: Ctrl+C daba
echo.
python app.py
pause
