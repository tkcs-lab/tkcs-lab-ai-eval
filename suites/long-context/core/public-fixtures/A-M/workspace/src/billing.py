def charge_cents(units: int, rate: int, *, legacy: bool = False) -> int:
    if units < 0 or rate < 0:
        raise ValueError("negative input")
    return units * rate
