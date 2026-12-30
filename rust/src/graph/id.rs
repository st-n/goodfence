pub fn family_id(members: &[String]) -> String {
    let mut names: Vec<_> = members.iter().map(String::as_str).collect();
    names.sort_unstable();
    names.dedup();
    let id = crate::blake2s::blake2s(names.join("\n").as_bytes());
    format!("cf-{:08x}", u32::from_be_bytes(id))
}
