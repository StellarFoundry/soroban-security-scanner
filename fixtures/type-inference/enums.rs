enum Mode {
    Read,
    Write(u32),
}

fn enum_bindings() {
    let read = Mode::Read;
    let write = Mode::Write(1);
    let nested = Some(Mode::Read);
    let external = External::Variant;
    let _ = (read, write, nested, external);
}
