fn countdown(value: u32) -> u32 {
    if value == 0 {
        return 0;
    }
    countdown(value - 1)
}

pub fn entry(value: u32) -> u32 {
    countdown(value)
}
