fn is_even(value: u32) -> bool {
    if value == 0 {
        true
    } else {
        is_odd(value - 1)
    }
}

fn is_odd(value: u32) -> bool {
    if value == 0 {
        false
    } else {
        is_even(value - 1)
    }
}

pub fn entry(value: u32) -> bool {
    is_even(value)
}
