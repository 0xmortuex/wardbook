@echo off
rem Open the wardbook control panel (panel.html next to this script) in its own window.
rem Microsoft Edge app mode with a file:/// URL; the default browser if Edge is not found.
rem No elevation, no server, nothing installed. Paths with spaces are handled.
setlocal EnableExtensions DisableDelayedExpansion

set "PAGE=%~dp0panel.html"
if not exist "%PAGE%" (
  echo wardbook: panel.html not found next to this script: "%PAGE%" 1>&2
  exit /b 1
)

rem Build a file:/// URL: backslashes to slashes, spaces and # escaped.
set "URL=%PAGE:\=/%"
rem Delayed expansion only here: an expanded value is not re-scanned, so a ! in the path is safe.
setlocal EnableDelayedExpansion
set "URL=!URL:%%=%%25!"
set "URL=!URL: =%%20!"
set "URL=!URL:#=%%23!"
for /f "delims=" %%U in ("file:///!URL!") do endlocal & set "URL=%%U"

set "EDGE="
for %%E in ("%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe" "%ProgramFiles%\Microsoft\Edge\Application\msedge.exe" "%LocalAppData%\Microsoft\Edge\Application\msedge.exe") do (
  if not defined EDGE if exist "%%~E" set "EDGE=%%~E"
)

if defined EDGE (
  start "" "%EDGE%" --app="%URL%" --new-window
) else (
  echo wardbook: Microsoft Edge not found; opening in the default browser. 1>&2
  start "" "%URL%"
)
endlocal
