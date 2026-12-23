struct Receipt {
    amount: u64,
}

fn make_receipt() -> Receipt {
    Receipt { amount: 1 }
}

fn make_amount() -> u64 {
    10u64
}

fn conflicting() -> u32 {
    1
}

#[allow(dead_code)]
fn conflicting() -> u64 {
    2
}

pub fn call_bindings() {
    let receipt = make_receipt();
    let amount = make_amount();
    let derived = amount;
    let conflict = conflicting();
    let unknown = external_call();
    let _ = (receipt, amount, derived, conflict, unknown);
}
