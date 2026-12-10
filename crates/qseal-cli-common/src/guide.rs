//! `--guide` output.

/// Print a step-by-step guide to stdout.
pub fn print(text: &str) {
    print!("{text}");
    if !text.ends_with('\n') {
        println!();
    }
}
