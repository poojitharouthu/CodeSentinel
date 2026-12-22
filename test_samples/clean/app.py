def calculate_total(price, quantity):
    if price < 0 or quantity < 0:
        raise ValueError("Invalid values")
    return price * quantity