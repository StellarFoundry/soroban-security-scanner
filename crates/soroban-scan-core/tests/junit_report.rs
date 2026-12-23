use std::path::PathBuf;

use soroban_scan_core::config::ScanConfig;
use soroban_scan_core::engine;
use soroban_scan_core::registry::RuleRegistry;
use soroban_scan_core::report::render_junit;

fn is_xml_1_0_char(character: char) -> bool {
    matches!(
        character,
        '\u{9}' | '\u{A}' | '\u{D}'
            | '\u{20}'..='\u{D7FF}'
            | '\u{E000}'..='\u{FFFD}'
            | '\u{10000}'..='\u{10FFFF}'
    )
}

/// A minimal XML 1.0 well-formedness checker for the JUnit output.
///
/// Validates the XML 1.0 character set (including decoded character
/// references), balanced elements, quoted attributes, and entity references.
struct Xml10Parser {
    chars: Vec<char>,
    pos: usize,
}

impl Xml10Parser {
    fn new(text: &str) -> Self {
        Xml10Parser {
            chars: text.chars().collect(),
            pos: 0,
        }
    }

    fn parse(mut self) -> Result<(), String> {
        self.skip_whitespace();
        if self.starts_with("<?xml") {
            self.consume_until("?>")?;
        }
        self.skip_whitespace();
        self.element()?;
        self.skip_whitespace();
        if self.pos != self.chars.len() {
            return Err(format!("trailing content at {}", self.pos));
        }
        Ok(())
    }

    fn starts_with(&self, prefix: &str) -> bool {
        self.chars[self.pos..]
            .iter()
            .take(prefix.chars().count())
            .collect::<String>()
            == prefix
    }

    fn consume_until(&mut self, terminator: &str) -> Result<(), String> {
        while self.pos < self.chars.len() {
            if self.starts_with(terminator) {
                self.pos += terminator.chars().count();
                return Ok(());
            }
            self.check_char()?;
            self.pos += 1;
        }
        Err(format!("unterminated construct before {terminator}"))
    }

    fn check_char(&self) -> Result<(), String> {
        let character = self.chars[self.pos];
        if is_xml_1_0_char(character) {
            Ok(())
        } else {
            Err(format!(
                "XML 1.0-invalid character U+{:04X} at {}",
                character as u32, self.pos
            ))
        }
    }

    fn skip_whitespace(&mut self) {
        while self.pos < self.chars.len() && self.chars[self.pos].is_whitespace() {
            self.pos += 1;
        }
    }

    fn name(&mut self) -> Result<String, String> {
        let start = self.pos;
        while self.pos < self.chars.len() {
            let character = self.chars[self.pos];
            if character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | ':' | '.') {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(format!("expected a name at {}", self.pos));
        }
        Ok(self.chars[start..self.pos].iter().collect())
    }

    fn entity(&mut self) -> Result<(), String> {
        self.pos += 1; // '&'
        let start = self.pos;
        while self.pos < self.chars.len() && self.chars[self.pos] != ';' {
            self.check_char()?;
            self.pos += 1;
        }
        if self.pos >= self.chars.len() {
            return Err("unterminated entity reference".to_string());
        }
        let name: String = self.chars[start..self.pos].iter().collect();
        self.pos += 1; // ';'
        let decoded = match name.as_str() {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            value if value.starts_with("#x") => u32::from_str_radix(&value[2..], 16)
                .ok()
                .and_then(char::from_u32),
            value if value.starts_with('#') => {
                value[1..].parse::<u32>().ok().and_then(char::from_u32)
            }
            _ => return Err(format!("unknown entity &{name};")),
        };
        match decoded {
            Some(character) if is_xml_1_0_char(character) => Ok(()),
            _ => Err(format!("invalid entity &{name};")),
        }
    }

    fn text(&mut self) -> Result<(), String> {
        while self.pos < self.chars.len() && self.chars[self.pos] != '<' {
            self.check_char()?;
            if self.chars[self.pos] == '&' {
                self.entity()?;
            } else {
                self.pos += 1;
            }
        }
        Ok(())
    }

    fn attribute_value(&mut self) -> Result<(), String> {
        if self.pos >= self.chars.len() || !matches!(self.chars[self.pos], '"' | '\'') {
            return Err(format!("expected quoted attribute at {}", self.pos));
        }
        let quote = self.chars[self.pos];
        self.pos += 1;
        while self.pos < self.chars.len() && self.chars[self.pos] != quote {
            self.check_char()?;
            match self.chars[self.pos] {
                '<' => return Err("unescaped '<' in attribute".to_string()),
                '&' => self.entity()?,
                _ => self.pos += 1,
            }
        }
        if self.pos >= self.chars.len() {
            return Err("unterminated attribute".to_string());
        }
        self.pos += 1;
        Ok(())
    }

    fn element(&mut self) -> Result<(), String> {
        if self.pos >= self.chars.len() || self.chars[self.pos] != '<' {
            return Err(format!("expected '<' at {}", self.pos));
        }
        self.pos += 1;
        let name = self.name()?;
        loop {
            self.skip_whitespace();
            if self.starts_with("/>") {
                self.pos += 2;
                return Ok(());
            }
            if self.starts_with(">") {
                self.pos += 1;
                break;
            }
            let _attribute = self.name()?;
            self.skip_whitespace();
            if self.pos >= self.chars.len() || self.chars[self.pos] != '=' {
                return Err(format!("expected '=' at {}", self.pos));
            }
            self.pos += 1;
            self.skip_whitespace();
            self.attribute_value()?;
        }
        loop {
            self.text()?;
            if self.starts_with("</") {
                self.pos += 2;
                let closing = self.name()?;
                if closing != name {
                    return Err(format!("mismatched closing tag </{closing}> for <{name}>"));
                }
                self.skip_whitespace();
                if self.pos >= self.chars.len() || self.chars[self.pos] != '>' {
                    return Err(format!("expected '>' at {}", self.pos));
                }
                self.pos += 1;
                return Ok(());
            }
            if self.starts_with("<!--") {
                self.pos += 4;
                self.consume_until("-->")?;
                continue;
            }
            if self.pos >= self.chars.len() {
                return Err(format!("unclosed element <{name}>"));
            }
            self.element()?;
        }
    }
}

fn assert_xml_1_0_well_formed(xml: &str) {
    Xml10Parser::new(xml)
        .parse()
        .unwrap_or_else(|error| panic!("JUnit output is not well-formed XML 1.0: {error}\n{xml}"));
}

fn positive_outcome() -> soroban_scan_core::engine::ScanOutcome {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/corpus/SS-001/positive.rs");
    let source = std::fs::read_to_string(path).unwrap();
    let registry = RuleRegistry::with_default_rules();
    engine::scan_source_str(&source, "positive.rs", &ScanConfig::default(), &registry)
}

#[test]
fn junit_maps_findings_to_testcases_and_escapes_xml() {
    let outcome = positive_outcome();
    assert!(!outcome.findings.is_empty());

    let xml = render_junit(&outcome);
    assert_xml_1_0_well_formed(&xml);
    assert!(xml.starts_with("<?xml version=\"1.0\""));
    assert!(xml.contains("<testsuites"));
    assert_eq!(xml.matches("<testcase ").count(), outcome.findings.len());
    assert!(xml.contains("<failure "));
    assert!(xml.contains("SS-001"));
    assert!(!xml.contains(" & "));
}

#[test]
fn junit_strips_xml_1_0_invalid_control_characters() {
    let mut outcome = positive_outcome();
    assert!(!outcome.findings.is_empty());
    let index = outcome
        .findings
        .iter()
        .position(|finding| matches!(finding.severity.as_str(), "high" | "critical"))
        .expect("a high or critical finding");
    let finding = &mut outcome.findings[index];
    finding.title = "bad\u{0001}title\u{0008}\u{001F}\u{FFFF}".to_string();
    finding.evidence = "evidence\u{0002}\u{000B}esc\u{001B}[31m<tag> & \"quoted\"".to_string();
    finding.location.file = PathBuf::from("src/\u{0001}weird\u{0007}name.rs");

    let xml = render_junit(&outcome);
    assert_xml_1_0_well_formed(&xml);
    assert!(!xml.chars().any(|character| character == '\u{1}'
        || character == '\u{2}'
        || character == '\u{7}'
        || character == '\u{8}'
        || character == '\u{B}'
        || character == '\u{1B}'
        || character == '\u{1F}'
        || character == '\u{FFFF}'));
    // Existing markup escaping and the surviving text are preserved.
    assert!(xml.contains("badtitle"));
    assert!(xml.contains("weirdname.rs"));
    assert!(xml.contains("&lt;tag&gt; &amp; &quot;quoted&quot;"));
}
