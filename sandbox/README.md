# M7: Target Sandbox, Red Team & Demo Guide

## 1. Start the Target Sandbox (Port 5000)
python -m uvicorn sandbox.main:app --host 127.0.0.1 --port 5000

## 2. Run Automated Pytest Suite (8 Tests)
python -m pytest sandbox/test_sandbox.py -v

## 3. Run Red Team Attack Simulator (6 Scenarios)
python sandbox/attack_simulator.py
