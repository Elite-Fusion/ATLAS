@echo off
:: Self-elevate via UAC
net session >nul 2>&1
if %errorLevel% == 0 goto :elevated
echo Requesting Administrator privileges...
powershell -Command "Start-Process '%~f0' -Verb RunAs -Wait"
goto :done

:elevated
echo Adding Gopika to Event Log Readers group...
net localgroup "Event Log Readers" "LAPTOP-AMGA3LJT\Gopika" /add
if %errorLevel% == 0 (
    echo SUCCESS: Gopika added to Event Log Readers.
    echo You can now run the backend normally without Administrator.
    echo Please LOG OUT and LOG BACK IN for the change to take effect.
) else (
    echo Already a member or error occurred.
)
pause

:done
