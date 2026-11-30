//! Prove the key arguments of direct Redis calls in a bounded Lua subset.
use bytes::Bytes;
use std::{cell::RefCell, sync::Arc};

const MAX_SCRIPT_BYTES: usize = 4096;
const MAX_DEPTH: usize = 12;

// Repeated polling scripts share their syntax proof. Key names and invocation
// arguments are never cached, and an unsupported body gets the same fast path.
struct CachedScript {
    body: Bytes,
    keys: Option<Arc<[usize]>>,
}
thread_local! { static LAST: RefCell<Option<CachedScript>> = const { RefCell::new(None) }; }

pub(super) fn accessed_keys(body: &Bytes) -> Option<Arc<[usize]>> {
    if body.len() > MAX_SCRIPT_BYTES {
        return None;
    }
    LAST.with_borrow_mut(|last| {
        if let Some(previous) = last
            && previous.body == *body
        {
            return previous.keys.clone();
        }
        let proof = std::str::from_utf8(body).ok().and_then(|text| {
            let mut script = Script {
                text,
                locals: Vec::new(),
                keys: Vec::new(),
            };
            script.block(0)?;
            script.keys.sort_unstable();
            script.keys.dedup();
            Some(Arc::from(script.keys))
        });
        *last = Some(CachedScript {
            body: Bytes::copy_from_slice(body),
            keys: proof.clone(),
        });
        proof
    })
}

struct Script<'a> {
    text: &'a str,
    locals: Vec<&'a str>,
    keys: Vec<usize>,
}

enum Argument {
    Key(usize),
    Value,
}

impl<'a> Script<'a> {
    fn block(&mut self, depth: usize) -> Option<()> {
        if depth > MAX_DEPTH {
            return None;
        }
        loop {
            self.trim();
            if self.text.is_empty() {
                return (depth == 0).then_some(());
            }
            if self.eat(";") {
                continue;
            }
            match self.word()? {
                "end" => return (depth > 0).then_some(()),
                "local" => {
                    let name = self.local_name()?;
                    self.require("=")?;
                    self.value(depth)?;
                    self.locals.push(name);
                }
                "for" => {
                    let scope = self.locals.len();
                    let mut names = vec![self.local_name()?];
                    while self.eat(",") {
                        names.push(self.local_name()?);
                    }
                    if self.word()? != "in" || !matches!(self.word()?, "ipairs" | "pairs") {
                        return None;
                    }
                    self.require("(")?;
                    self.value(depth)?;
                    self.require(")")?;
                    if self.word()? != "do" {
                        return None;
                    }
                    self.locals.extend(names);
                    self.block(depth + 1)?;
                    self.locals.truncate(scope);
                }
                "return" => {
                    self.value(depth)?;
                }
                "redis" => self.call(depth)?,
                _ => return None,
            }
        }
    }

    /// A key must occupy a complete argument. Concatenations, aliases, calls
    /// through the environment and computed command names have no proof.
    fn value(&mut self, depth: usize) -> Option<Argument> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.trim();
        if self.text.starts_with(['\'', '"']) {
            self.quoted()?;
            return Some(Argument::Value);
        }
        let name = self.word()?;
        match name {
            "KEYS" | "ARGV" => {
                self.require("[")?;
                let index = self.word()?.parse::<usize>().ok().filter(|&n| n > 0)?;
                self.require("]")?;
                Some(if name == "KEYS" {
                    Argument::Key(index - 1)
                } else {
                    Argument::Value
                })
            }
            "redis" => {
                self.call(depth + 1)?;
                Some(Argument::Value)
            }
            "nil" | "false" | "true" => Some(Argument::Value),
            _ if name.bytes().all(|b| b.is_ascii_digit()) || self.locals.contains(&name) => {
                Some(Argument::Value)
            }
            _ => None,
        }
    }

    fn call(&mut self, depth: usize) -> Option<()> {
        self.require(".")?;
        if !matches!(self.word()?, "call" | "pcall") {
            return None;
        }
        self.require("(")?;
        let command = self.quoted()?.to_ascii_uppercase();
        // COPY can select a different database. A nested script has its own
        // footprint. Neither operation is described by this database's keys.
        if matches!(command.as_str(), "COPY" | "EVAL" | "EVALSHA") {
            return None;
        }
        let mut arguments = Vec::new();
        while self.eat(",") {
            arguments.push(self.value(depth)?);
        }
        self.require(")")?;
        // The remaining supported command layouts depend only on arity.
        let mut keys = crate::key_slots::data_key_positions(&command, arguments.len())
            .ok()?
            .peekable();
        keys.peek()?;
        for key in keys {
            let Argument::Key(index) = arguments.get(key)? else {
                return None;
            };
            self.keys.push(*index);
        }
        Some(())
    }

    fn trim(&mut self) {
        self.text = self
            .text
            .trim_start_matches(|c: char| c.is_ascii_whitespace());
    }
    fn eat(&mut self, token: &str) -> bool {
        self.trim();
        if let Some(rest) = self.text.strip_prefix(token) {
            self.text = rest;
            true
        } else {
            false
        }
    }
    fn require(&mut self, token: &str) -> Option<()> {
        self.eat(token).then_some(())
    }
    fn local_name(&mut self) -> Option<&'a str> {
        let name = self.word()?;
        (!matches!(
            name,
            "KEYS" | "ARGV" | "redis" | "pairs" | "ipairs" | "_G" | "_ENV"
        ) && !name.as_bytes()[0].is_ascii_digit())
        .then_some(name)
    }
    fn word(&mut self) -> Option<&'a str> {
        self.trim();
        let size = self
            .text
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        if size == 0 {
            return None;
        }
        let (word, rest) = self.text.split_at(size);
        self.text = rest;
        Some(word)
    }
    fn quoted(&mut self) -> Option<&'a str> {
        self.trim();
        let quote = self
            .text
            .chars()
            .next()
            .filter(|&c| c == '\'' || c == '"')?;
        let (value, rest) = self.text[1..].split_once(quote)?;
        if value.contains(['\\', '\n', '\r']) {
            return None;
        }
        self.text = rest;
        Some(value)
    }
}
