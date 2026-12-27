//! Exercise the skill's shell examples against clap without executing them.
use super::*;
use std::{fs, path::Path};

#[test]
fn skill_shell_examples_match_the_command_line() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("plugins/ai-engine/skills/be-replay");
    let mut pages = vec![root.join("SKILL.md")];
    for file in fs::read_dir(root.join("references")).unwrap() {
        let path = file.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "md") {
            pages.push(path);
        }
    }
    let mut commands = std::collections::BTreeSet::new();
    for page in pages {
        let body = fs::read_to_string(&page).unwrap().replace("\\\n", " ");
        for block in body.split("```").skip(1).step_by(2) {
            let mut lines = block.lines();
            if !matches!(lines.next().map(str::trim), Some("sh" | "bash")) {
                continue;
            }
            for line in lines.map(str::trim).filter(|l| l.starts_with("be-replay ")) {
                check_command(&page, line);
                commands.insert(line.split_whitespace().nth(1).unwrap().to_owned());
            }
        }
    }
    for name in ["findings", "inputs", "events", "sequences"] {
        assert!(commands.contains(name), "missing skill examples for {name}");
    }
}

// Examples contain single-word arguments, optional groups and shell
// redirection. Parse each mutually exclusive input source separately.
fn check_command(page: &Path, line: &str) {
    if let Some((prefix, choices)) = line.split_once(" [")
        && choices.contains(" | ")
    {
        for option in choices.trim_end_matches(']').split(" | ") {
            check_command(page, &format!("{prefix} {option}"));
        }
        return;
    }
    let args = line
        .split_whitespace()
        .take_while(|word| *word != ">")
        .map(|word| match word.trim_matches(['[', ']', '\'', '"']) {
            "UUID" | "$ASSIGNMENT" | "$assignment" | "$ATTEMPT" => {
                "9c16b231-731a-45f4-aca0-dfbb04217ae5"
            }
            "SEQ" | "REQUEST" | "LAST_SEQ" | "$SEQ" | "$seq" | "$admission_seq"
            | "$request_seq" | "$FROM" => "21",
            other => other,
        });
    Cli::try_parse_from(args).unwrap_or_else(|err| panic!("{}\n{line}\n{err}", page.display()));
}
