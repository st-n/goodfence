//! Commands that only the policy with a baseline needs. Each says what to do instead.

fn gone(command: &str, instead: &str) -> i32 {
    eprintln!("goodfence {command}: this command is gone. {instead}");
    2
}

pub fn rekey(_args: &[String]) -> i32 {
    gone("rekey", "With version 2 of the policy nothing is counted again and files move freely, but a new name in an old circle of imports needs an owner: goodfence migrate --write")
}

pub fn waive(_args: &[String]) -> i32 {
    gone(
        "waive",
        "Exceptions are no longer stored: with version 2 of the policy (goodfence migrate --write) an owner lets a finding of one change through with goodfence accept.",
    )
}

pub fn variant(_args: &[String]) -> i32 {
    gone(
        "variant",
        "Copies that are on the target branch may stay without a list, and with version 2 of the policy (goodfence migrate --write) an owner lets a new one through with goodfence accept.",
    )
}

pub fn policy(_args: &[String]) -> i32 {
    gone(
        "policy",
        "A policy is no longer accepted by a command: commit .goodfence/ and merge it, and from then on every check compares it with the one on the target branch.",
    )
}
