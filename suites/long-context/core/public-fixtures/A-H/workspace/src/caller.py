from src.billing import charge_cents
def invoice(n,r,old=False):
    return charge_cents(n,r,legacy=old)
