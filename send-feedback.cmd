@ECHO OFF
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0build.ps1"
IF ERRORLEVEL 1 PAUSE & EXIT /B 1
START "" "%~dp0build\TenkisUnblock.exe" feedback
