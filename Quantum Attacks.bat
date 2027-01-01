@echo off
title Quantum Attacks
cd /d "%~dp0"
python QuantumAttacks.py
if errorlevel 1 pause
