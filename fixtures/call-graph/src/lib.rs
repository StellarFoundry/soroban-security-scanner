pub mod ambiguous;
pub mod facade;
pub mod ops;

pub fn entry() {
    facade::run();
    #[cfg(any())]
    ambiguous::run();
}
