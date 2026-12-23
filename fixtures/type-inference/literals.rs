pub fn literal_bindings() {
    let flag = true;
    let letter = 'x';
    let text = "hello";
    let byte = b'a';
    let small = 7u32;
    let wide = -42i128;
    let ratio = 1.5f64;
    let ambiguous_int = 7;
    let unsuffixed_float = 1.5;
    let no_initializer: u32;
    let _ = (
        flag,
        letter,
        text,
        byte,
        small,
        wide,
        ratio,
        ambiguous_int,
        unsuffixed_float,
        no_initializer,
    );
}
