@echo off
color 0A
:LOOP
cls
cd C:\Scripts\
python human_simulator.py
echo.
timeout /t 3 > NUL