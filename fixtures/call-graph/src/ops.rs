pub mod flow {
    pub fn validate() {
        normalize();
    }

    fn normalize() {}

    pub fn recurse(depth: u32) {
        if depth > 0 {
            recurse(depth - 1);
        }
    }
}
