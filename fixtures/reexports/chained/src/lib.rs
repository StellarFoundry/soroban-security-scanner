mod facade_one;
mod facade_two;
mod inner;

pub fn run() {
    crate::facade_two::second();
}
