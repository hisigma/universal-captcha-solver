@echo off
cd /d "%~dp0"
if not exist "models\yolo12x.pt" (
    echo AVISO: modelos nao encontrados em models\
    echo Baixe pelos links do README.
)
python captcha_solver.py %*
pause