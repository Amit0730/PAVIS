@echo off
cd /d "%~dp0"
python verify_shared.py
if errorlevel 1 (echo Shared Qwen test failed. See details above.) else (echo PAVIS received a Qwen response.)
pause

