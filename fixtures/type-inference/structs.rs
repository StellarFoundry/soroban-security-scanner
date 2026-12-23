struct Token {
    amount: i128,
}

struct Pair(u32, u32);

struct Marker;

impl Token {
    fn new(amount: i128) -> Token {
        Token { amount }
    }
}

fn struct_bindings() {
    let token = Token { amount: 1 };
    let pair = Pair(1, 2);
    let marker = Marker;
    let built = Token::new(1);
    let address = Address::new(&env, &bytes);
    let unknown = unknown_constructor();
    let _ = (token, pair, marker, built, address, unknown);
}
