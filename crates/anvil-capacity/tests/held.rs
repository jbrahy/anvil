use anvil_capacity::{Held, sockets_held};

#[test]
fn held_guards_raise_and_restore_the_count() {
    let base = sockets_held();
    let a = Held::new();
    let b = Held::new();
    assert_eq!(sockets_held(), base + 2);
    drop(a);
    assert_eq!(sockets_held(), base + 1);
    drop(b);
    assert_eq!(sockets_held(), base);
}
