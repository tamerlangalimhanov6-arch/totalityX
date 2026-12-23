# Build a standalone Windows executable of totalityX into dist\totalityX.
# Requirements: .venv created from requirements-build.txt (PySide6, psutil, PyInstaller).
# Usage: powershell -ExecutionPolicy Bypass -File build.ps1 [-Test]
#   -Test  additionally runs `totalityX.exe --self-test` headlessly and prints the JSON report.

param([switch]$Test)

$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

$py = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $py)) {
    Write-Host 'Не найдено виртуальное окружение .venv.' -ForegroundColor Red
    Write-Host 'Создайте его и установите зависимости:'
    Write-Host '  python -m venv .venv'
    Write-Host '  .\.venv\Scripts\python.exe -m pip install -r requirements-build.txt'
    exit 1
}

& $py -c "import importlib.util, sys; sys.exit(0 if importlib.util.find_spec('PyInstaller') else 1)"
if ($LASTEXITCODE -ne 0) {
    Write-Host 'PyInstaller не установлен. Выполните:' -ForegroundColor Red
    Write-Host '  .\.venv\Scripts\python.exe -m pip install -r requirements-build.txt'
    exit 1
}

$icon = Join-Path $PSScriptRoot 'assets\totalityx.ico'
if (-not (Test-Path -LiteralPath $icon)) {
    Write-Host 'Генерация иконки...'
    & $py -X utf8 (Join-Path $PSScriptRoot 'scripts\make_icon.py')
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host 'Сборка через PyInstaller...'
& $py -m PyInstaller --noconfirm --clean (Join-Path $PSScriptRoot 'totalityx.spec')
if ($LASTEXITCODE -ne 0) {
    Write-Host 'Сборка завершилась с ошибкой.' -ForegroundColor Red
    exit $LASTEXITCODE
}

# Portable folders next to the executable (so they are easy to find and edit).
$dist = Join-Path $PSScriptRoot 'dist\totalityX'
if (-not (Test-Path -LiteralPath $dist)) {
    Write-Host "Не найдена папка результата: $dist" -ForegroundColor Red
    exit 1
}
foreach ($name in @('restrictions', 'othersoftware')) {
    $src = Join-Path $PSScriptRoot $name
    $dst = Join-Path $dist $name
    if (Test-Path -LiteralPath $src) {
        Copy-Item -LiteralPath $src -Destination $dst -Recurse -Force
    }
}
foreach ($file in @('LICENSE', 'README.md', 'THIRD_PARTY_NOTICES.md')) {
    $src = Join-Path $PSScriptRoot $file
    if (Test-Path -LiteralPath $src) {
        Copy-Item -LiteralPath $src -Destination $dist -Force
    }
}

Write-Host ''
Write-Host "Готово: $(Join-Path $dist 'totalityX.exe')" -ForegroundColor Green

if ($Test) {
    Write-Host ''
    Write-Host 'Самопроверка собранного приложения (--self-test)...'
    $report = Join-Path $dist 'selftest-report.json'
    $testData = Join-Path $dist 'selftest-data'
    if (Test-Path -LiteralPath $report) { Remove-Item -LiteralPath $report -Force }
    if (Test-Path -LiteralPath $testData) { Remove-Item -LiteralPath $testData -Recurse -Force }
    $oldPlatform = $env:QT_QPA_PLATFORM
    $oldData = $env:TOTALITYX_DATA_DIR
    try {
        $env:QT_QPA_PLATFORM = 'offscreen'
        $env:TOTALITYX_DATA_DIR = $testData
        $argLine = '--self-test "{0}"' -f $report
        $proc = Start-Process -FilePath (Join-Path $dist 'totalityX.exe') -ArgumentList $argLine -PassThru -Wait
        $code = $proc.ExitCode
    } finally {
        if ($null -eq $oldPlatform) { Remove-Item Env:\QT_QPA_PLATFORM -ErrorAction SilentlyContinue } else { $env:QT_QPA_PLATFORM = $oldPlatform }
        if ($null -eq $oldData) { Remove-Item Env:\TOTALITYX_DATA_DIR -ErrorAction SilentlyContinue } else { $env:TOTALITYX_DATA_DIR = $oldData }
    }
    if (Test-Path -LiteralPath $report) {
        Get-Content -LiteralPath $report -Raw -Encoding UTF8 | Write-Host
    } else {
        Write-Host 'Отчёт самопроверки не создан.' -ForegroundColor Red
    }
    if ($code -ne 0) {
        Write-Host "Самопроверка не пройдена (код $code)." -ForegroundColor Red
        exit $code
    }
    Write-Host 'Самопроверка пройдена.' -ForegroundColor Green
}
