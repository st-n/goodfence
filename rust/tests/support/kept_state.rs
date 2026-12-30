//! Safe code that a compiler with a fault gets wrong: the second line keeps `Some(true)` from the first one.
//! With LLVM 23.1 and `opt-level` 2 or 3 it prints `None` there. The test `release_form` compiles this file.
fn space(b: u8) -> bool { b == b' ' }
fn trim_end(mut text: &[u8]) -> &[u8] { while let [rest @ .., last] = text && space(*last) { text = rest; } text }
fn trim(mut text: &[u8]) -> &[u8] { while let [first, rest @ ..] = text && space(*first) { text = rest; } trim_end(text) }
fn section(line: &[u8]) -> Option<(&[u8], bool)> {
    let head = trim(line).strip_suffix(b"]")?;
    let start = head.len() - head.iter().rev().take_while(|&&b| b != b'[').count();
    let before = head[..start].strip_suffix(b"[")?;
    (start < head.len()).then(|| (trim(&head[start..]), trim(before).is_empty()))
}
fn show(state: Option<bool>) {
    print!("{state:?} ");
}
fn lines(text: &[&[u8]]) {
    let mut state = None;
    for line in text {
        if state == Some(false) && !line.contains(&b'=') {
            state = None;
        }
        if let Some((name, alone)) = section(line) {
            state = if name == b"a" { Some(alone || state == Some(true)) } else { None };
        }
        show(state.filter(|&alone| alone || section(line).is_none()));
    }
}
fn main() { lines(std::hint::black_box(&[b"[a]", b"b = c [a]", b"x"])); }
