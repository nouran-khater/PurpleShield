"""Checks that this machine can run PurpleShield.   python tools\\check_env.py"""
import importlib
import sys

CORE = [("watchdog", "watchdog"), ("psutil", "psutil"), ("yaml", "PyYAML"), ("pytest", "pytest")]
ML = [("sklearn", "scikit-learn"), ("pandas", "pandas"), ("numpy", "numpy"), ("joblib", "joblib")]
OPTIONAL = [("docx", "python-docx"), ("openpyxl", "openpyxl"), ("fpdf", "fpdf2")]


def check(group, title, required):
    print(f"\n{title}")
    bad = 0
    for module, pip_name in group:
        try:
            m = importlib.import_module(module)
            print(f"  OK       {pip_name} {getattr(m, '__version__', '')}")
        except Exception as e:                       # ImportError or a broken install
            bad += 1
            print(f"  MISSING  {pip_name}   ({type(e).__name__})")
    return bad if required else 0


print(f"Python {sys.version.split()[0]}  on  {sys.platform}")
bad = check(CORE, "Core (requirements.txt)", True)
bad += check(ML, "Phase 3 ML (requirements-ml.txt)", True)
check(OPTIONAL, "Optional real decoys (requirements-decoys.txt)", False)
print("\nRESULT:", "all required packages found" if not bad else
      f"{bad} required package(s) missing. Run: pip install -r requirements.txt")
