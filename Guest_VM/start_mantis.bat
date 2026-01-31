@echo off
title MANTIS WATCHDOG
color 0A
:LOOP
cls
echo Watchdog online. Start server...
cd C:\Mantis\
python server.py
echo.
echo server crash. Restarting in 3 seconds...
timeout /t 3 > NUL