//! Categorized parent `--help`.
//!
//! clap lists subcommands in a single block. qseal groups them by category, so
//! the parent command uses a custom template and its subcommands are hidden
//! from the automatic listing (they remain fully usable).

use std::fmt::Write;

use clap::builder::styling::Styles;

/// A group of commands shown under one heading.
pub struct Category {
    /// Heading, e.g. `Key Management`.
    pub heading: &'static str,
    /// `(command, one-line description)` pairs.
    pub commands: &'static [(&'static str, &'static str)],
}

/// Build the parent help template.
///
/// `footer` is printed after the option list.
pub fn parent_template(categories: &[Category], footer: &str) -> String {
    let styles = Styles::styled();
    let header = styles.get_header();
    let literal = styles.get_literal();
    let width = categories
        .iter()
        .flat_map(|c| c.commands.iter().map(|(name, _)| name.len()))
        .max()
        .unwrap_or(0);

    let mut out = String::from("{name} - {about}\n\n{usage-heading} {usage}\n\n");
    for cat in categories {
        let _ = writeln!(
            out,
            "{}{}:{}",
            header.render(),
            cat.heading,
            header.render_reset()
        );
        for (name, about) in cat.commands {
            let _ = writeln!(
                out,
                "  {}{name:<width$}{}   {about}",
                literal.render(),
                literal.render_reset()
            );
        }
        out.push('\n');
    }
    let _ = write!(
        out,
        "{}Options:{}\n{{options}}\n\n{footer}",
        header.render(),
        header.render_reset()
    );
    out
}
