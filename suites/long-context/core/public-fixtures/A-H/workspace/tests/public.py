from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.billing import charge_cents
assert charge_cents(2, 5) == 10
assert charge_cents(100, 5) == 450
assert charge_cents(100, 5, legacy=True) == 500
print("public billing checks pass")
