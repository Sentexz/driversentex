@echo off
setlocal
cd /d "%~dp0"

if not defined WindowsSdkDir set "WindowsSdkDir=G:\Program Files\Windows Kits\10\"
if not defined VCToolsInstallDir (
    echo [ERROR] Falta VCToolsInstallDir. Ejecuta G:\LaunchBuildEnv.cmd primero.
    exit /b 1
)

set "CLX=%VCToolsInstallDir%bin\Hostx64\x64\cl.exe"
set "LNKX=%VCToolsInstallDir%bin\Hostx64\x64\link.exe"
if not exist "%CLX%" (
    echo [ERROR] Falta el compilador x64: %CLX%
    exit /b 1
)
if not exist "%LNKX%" (
    echo [ERROR] Falta el enlazador x64: %LNKX%
    exit /b 1
)

if not exist "%WindowsSdkDir%Include" (
    echo [ERROR] No existe %WindowsSdkDir%Include
    exit /b 1
)

set "SDK="
for /d %%D in ("%WindowsSdkDir%Include\10.*") do (
    if not defined SDK if exist "%%~D\km\ntddk.h" set "SDK=%%~nxD"
)
if not defined SDK (
    echo [ERROR] Ninguna version de SDK tiene km\ntddk.h en %WindowsSdkDir%Include
    exit /b 1
)

set "INC_KM=%WindowsSdkDir%Include\%SDK%\km"
set "INC_SH=%WindowsSdkDir%Include\%SDK%\shared"
set "INC_CRT=%WindowsSdkDir%Include\%SDK%\km\crt"
set "LIB_KM=%WindowsSdkDir%Lib\%SDK%\km\x64"

if not exist "%LIB_KM%\ntoskrnl.lib" (
    echo [ERROR] Falta %LIB_KM%\ntoskrnl.lib
    exit /b 1
)

echo SDK=%SDK%
if not exist "x64\Release" mkdir "x64\Release"
set "CFLAGS=/c /nologo /W3 /O2 /D_WIN64 /D_AMD64_ /DAMD64 /DNDEBUG /MT /GS- /Zc:wchar_t /Zc:forScope /GR- /kernel"

for %%F in (main disk smbios wmi firmware gpu nic ci) do (
    echo [cc] %%F.c
    "%CLX%" %CFLAGS% /I"%INC_KM%" /I"%INC_SH%" /I"%INC_CRT%" /Fo"x64\Release\%%F.obj" "%%F.c" || goto fail
)

echo [link] felonious.sys
"%LNKX%" /OUT:"x64\Release\felonious.sys" /NOLOGO /NODEFAULTLIB ^
  /LIBPATH:"%LIB_KM%" ^
  ntoskrnl.lib hal.lib wdmsec.lib BufferOverflowK.lib ^
  /SUBSYSTEM:NATIVE /DRIVER /ENTRY:DriverEntry /MACHINE:X64 /KERNEL ^
  "x64\Release\main.obj" "x64\Release\disk.obj" "x64\Release\smbios.obj" ^
  "x64\Release\wmi.obj" "x64\Release\firmware.obj" "x64\Release\nic.obj" ^
  "x64\Release\gpu.obj" "x64\Release\ci.obj" || goto fail

copy /Y "x64\Release\felonious.sys" "felonious.sys" >nul || goto fail
echo BUILD_OK
exit /b 0

:fail
echo BUILD_FAIL
exit /b 1