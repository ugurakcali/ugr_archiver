@echo off
setlocal
cd /d "%~dp0"
title UGR v6 - Otomatik Test, Derleme ve Kurulum

echo ==========================================================
echo   UGR Arsivleyici v6 - WinRAR Arayuzlu Coklu Format Yoneticisi
echo ==========================================================
echo.

:: 0. ACIK KALMIS ESKI PROGRAMI KAPAT
taskkill /F /IM UGR.exe >nul 2>&1
taskkill /F /IM ugr_archiver.exe >nul 2>&1

:: 1. KAYNAK DOSYA KONTROLU
set MISSING=0
for %%F in (main.rs archive.rs compress.rs crypto.rs formats.rs winrar_ui.rs dialogs.rs shell.rs) do (
    if not exist "src\%%F" (
        echo [EKSIK] src\%%F bulunamadi!
        set MISSING=1
    )
)
for %%F in (Cargo.toml build.rs) do (
    if not exist "%%F" (
        echo [EKSIK] %%F bulunamadi!
        set MISSING=1
    )
)
if "%MISSING%"=="1" goto :fail

echo [OK] Tum proje dosyalari hazir.
echo.

:: 2. DERLEYICI KONTROLU
where rustup >nul 2>&1
if not errorlevel 1 (
    rustup show active-toolchain | findstr /I "windows-gnu" >nul 2>&1
    if errorlevel 1 (
        rustup toolchain install stable-x86_64-pc-windows-gnu --profile minimal
        if errorlevel 1 goto :fail
        rustup default stable-x86_64-pc-windows-gnu
        if errorlevel 1 goto :fail
    )
)

:: 3. OTOMATIK TESTLER (Turkce yol/Drive senkron sorununu onlemek icin yerel onbellek + llvm-dlltool)
where rustup >nul 2>&1
if not errorlevel 1 (
    rustup component list --installed | findstr /I "llvm-tools" >nul 2>&1
    if errorlevel 1 (
        rustup component add llvm-tools
        if errorlevel 1 goto :fail
    )
)
for /f "delims=" %%S in ('rustc --print sysroot') do set "RUST_SYSROOT=%%S"
set "GNU_BIN=%RUST_SYSROOT%\lib\rustlib\x86_64-pc-windows-gnu\bin"
set "PATH=%RUST_SYSROOT%\bin;%GNU_BIN%;%PATH%"
set "DLLTOOL_BIN=%GNU_BIN%\llvm-dlltool.exe"
if not exist "%DLLTOOL_BIN%" (
    if not exist "%LOCALAPPDATA%\UGR\bin" mkdir "%LOCALAPPDATA%\UGR\bin"
    copy /Y "%GNU_BIN%\llvm-ar.exe" "%LOCALAPPDATA%\UGR\bin\llvm-dlltool.exe" >nul
    set "DLLTOOL_BIN=%LOCALAPPDATA%\UGR\bin\llvm-dlltool.exe"
)
set "RUSTFLAGS=-C dlltool=%DLLTOOL_BIN%"
set "CARGO_TARGET_DIR=%LOCALAPPDATA%\UGR\target_cache"
if not exist "%CARGO_TARGET_DIR%" mkdir "%CARGO_TARGET_DIR%"

echo [1/4] Otomatik testler calistiriliyor...
cargo test --release
if errorlevel 1 goto :fail
echo [OK] Tum testler gecti!
echo.

:: 4. IKONLU RELEASE DERLEME
echo [2/4] Ozel ikonlu UGR v6 derleniyor...
cargo build --release
if errorlevel 1 goto :fail
if not exist "%CARGO_TARGET_DIR%\release\ugr_archiver.exe" goto :fail
echo [OK] Derleme tamamlandi!
echo.

:: 5. KURULUM, CIFT-TIK VE BASAMAKLI SAG-TIK ENTEGRASYONU
echo [3/4] Windows kurulumu ve basamakli sag-tik menusu kuruluyor...
set "INSTALL_DIR=%LOCALAPPDATA%\Programs\UGR"
set "EXE_PATH=%INSTALL_DIR%\UGR.exe"

if not exist "%INSTALL_DIR%" mkdir "%INSTALL_DIR%"
copy /Y "%CARGO_TARGET_DIR%\release\ugr_archiver.exe" "%EXE_PATH%" >nul
if errorlevel 1 goto :fail

start /wait "" "%EXE_PATH%" --register-shell
if errorlevel 1 goto :fail

:: 6. BASLAT MENUSU VE SENDTO (GONDER) KISAYOLLARI
echo [4/4] Baslat Menusu ve Gonder kisayollari olusturuluyor...
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ws = New-Object -ComObject WScript.Shell; $exe = '%EXE_PATH%'; $sm = [Environment]::GetFolderPath('Programs'); $s1 = $ws.CreateShortcut((Join-Path $sm 'UGR Arsivleyici.lnk')); $s1.TargetPath = $exe; $s1.IconLocation = \"$exe,0\"; $s1.Save(); $st = [Environment]::GetFolderPath('SendTo'); $s2 = $ws.CreateShortcut((Join-Path $st 'UGR ile Paketle.lnk')); $s2.TargetPath = $exe; $s2.Arguments = '--pack-ui'; $s2.IconLocation = \"$exe,0\"; $s2.Save()"
if errorlevel 1 goto :fail

ie4uinit.exe -show >nul 2>&1

echo.
echo ==========================================================
echo   TAMAMDIR! Ozel ikonlu UGR v6 hazir.
echo   - Uygulama    : %EXE_PATH%
echo   - Sag-tik     : Dosya, klasor, .ugr, .zip, .rar, .7z menuleri aktif
echo   - Win 11 notu : Tam menu icin Shift + Sag Tik kullanabilirsiniz
echo ==========================================================
echo.
start "" "%EXE_PATH%"
pause
exit /b 0

:fail
echo.
echo Islem durduruldu. Yukaridaki hatayi kopyalayip gonderebilirsin.
pause
exit /b 1
