@echo off
color 0A
:LOOP
cls
cd C:\Mantis\
python human_simulator.py
echo.
timeout /t 3 > NUL