//! The compact item grammar of every table flag and variable, such as
//! `--service`/`RUNEWARP_SERVICES` and
//! `--tunnel`/`RUNEWARP_RELAY_TUNNELS`.
//!
//! An item is `NAME[,NAME...]=VALUE[,VALUE...][,key=value...]`. Commas are the only
//! separator, AWS-shorthand style: a piece without `=` continues the list before it (the
//! names, the values, or a list-valued option), and a piece with `=` starts an option. Option
//! keys are the item table's TOML keys. An empty option value is an empty list; an omitted
//! option is unset. Values cannot contain `,`, `=` or whitespace, and shell metacharacters
//! other than `*` (wildcard hostnames) and `[]` (IPv6 literals) are rejected.

use super::keys::{ItemOption, ItemOptionKind};

/// `?`, `&`, braces and other shell metacharacters. `*` (wildcard hostnames) and `[]` (IPv6
/// targets) stay allowed.
const SHELL_METACHARACTERS: &[char] = &[
    '?', '&', '{', '}', '(', ')', ';', '|', '<', '>', '$', '`', '\'', '"', '\\', '!',
];

/// A parsed option value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum OptionValue {
    Text(String),
    Bool(bool),
    List(Vec<String>),
}

/// One item split into its parts, before any key-specific validation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CompactItem {
    /// The list before `=`.
    pub(crate) names: Vec<String>,
    /// The piece after `=` and the pieces without `=` that continue it.
    pub(crate) values: Vec<String>,
    /// Options in the order given.
    pub(crate) options: Vec<(&'static str, OptionValue)>,
}

impl CompactItem {
    pub(crate) fn option(&self, key: &str) -> Option<&OptionValue> {
        self.options
            .iter()
            .find(|(option, _)| *option == key)
            .map(|(_, value)| value)
    }

    /// A list option's entries; an empty value is an empty list.
    pub(crate) fn list(&self, key: &str) -> Option<Vec<String>> {
        match self.option(key) {
            Some(OptionValue::List(values)) => Some(values.clone()),
            _ => None,
        }
    }
}

/// How errors describe an item: its whole shape and what its names and values are.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ItemShape {
    /// Such as `HOST[,HOST...]=IDENTITY[,IDENTITY...]`.
    pub(crate) usage: &'static str,
    /// One name, such as `hostname`.
    pub(crate) name: &'static str,
    /// One value, such as `target`.
    pub(crate) value: &'static str,
}

/// Splits one item. The error is the reason alone; callers name the flag or variable and the
/// item.
pub(crate) fn parse_compact_item(
    item: &str,
    options: &[ItemOption],
    shape: ItemShape,
) -> Result<CompactItem, String> {
    let pieces = split_pieces(item)?;
    let Some(index) = pieces.iter().position(|piece| piece.contains('=')) else {
        return Err(format!("expected {}", shape.usage));
    };
    let (last_name, first_value) = pieces[index].split_once('=').unwrap_or_default();
    if last_name.is_empty() {
        return Err(format!("empty {} before `=`", shape.name));
    }
    if first_value.is_empty() {
        return Err(format!("missing {} after `=`", shape.value));
    }
    let mut names = pieces[..index]
        .iter()
        .map(|&name| name.to_owned())
        .collect::<Vec<_>>();
    names.push(last_name.to_owned());
    let rest = &pieces[index + 1..];
    if first_value.contains('=') {
        return Err(format!("values cannot contain `=`: `{first_value}`"));
    }

    let (continued, rest) = split_values(rest);
    let mut values = vec![first_value.to_owned()];
    values.extend(continued);
    Ok(CompactItem {
        names,
        values,
        options: parse_options(rest, options)?,
    })
}

/// Splits an item that starts with its values because it has no names: `VALUE[,VALUE...]` and
/// options. Callers tell it from a named item by its first piece alone.
#[cfg(test)]
pub(crate) fn parse_unnamed_item(
    item: &str,
    options: &[ItemOption],
) -> Result<CompactItem, String> {
    let pieces = split_pieces(item)?;
    if let Some((_, value)) = pieces[0].split_once('=') {
        return Err(format!("values cannot contain `=`: `{value}`"));
    }
    let (values, rest) = split_values(&pieces);
    Ok(CompactItem {
        names: Vec::new(),
        values,
        options: parse_options(rest, options)?,
    })
}

/// The comma-separated pieces of an item, none of them empty.
fn split_pieces(item: &str) -> Result<Vec<&str>, String> {
    if item.chars().any(char::is_whitespace) {
        return Err("values cannot contain whitespace".to_owned());
    }
    if let Some(character) = item
        .chars()
        .find(|character| SHELL_METACHARACTERS.contains(character))
    {
        return Err(format!(
            "`{character}` is not accepted; add options as ,key=value and keep shell metacharacters out of values"
        ));
    }
    let pieces = item.split(',').collect::<Vec<_>>();
    if pieces.iter().any(|piece| piece.is_empty()) {
        return Err("empty piece between commas".to_owned());
    }
    Ok(pieces)
}

/// The values before the first option, and the options.
fn split_values<'a, 'b>(pieces: &'a [&'b str]) -> (Vec<String>, &'a [&'b str]) {
    let count = pieces
        .iter()
        .take_while(|piece| !piece.contains('='))
        .count();
    let (values, rest) = pieces.split_at(count);
    (values.iter().map(|&value| value.to_owned()).collect(), rest)
}

/// Parses `key=value` pieces; the first piece always contains `=`.
fn parse_options(
    pieces: &[&str],
    options: &[ItemOption],
) -> Result<Vec<(&'static str, OptionValue)>, String> {
    let mut parsed: Vec<(&'static str, OptionValue)> = Vec::new();
    for piece in pieces {
        let Some((key, value)) = piece.split_once('=') else {
            match parsed.last_mut() {
                Some((_, OptionValue::List(list))) if !list.is_empty() => {
                    list.push((*piece).to_owned());
                    continue;
                }
                Some((option, OptionValue::List(_))) => {
                    return Err(format!(
                        "stray `{piece}` after empty option `{option}=`; an empty value is an empty list"
                    ));
                }
                Some((option, _)) => {
                    return Err(format!(
                        "stray `{piece}` after option `{option}`, which takes one value"
                    ));
                }
                None => return Err(format!("stray `{piece}`")),
            }
        };
        if value.contains('=') {
            return Err(format!("option values cannot contain `=`: `{piece}`"));
        }
        let Some(option) = options.iter().find(|option| option.key == key) else {
            #[cfg(test)]
            if options.is_empty() {
                return Err(format!("unexpected `{piece}`"));
            }
            let known = options
                .iter()
                .map(|option| option.key)
                .collect::<Vec<_>>()
                .join(", ");
            return Err(format!("unknown option `{key}`; expected one of {known}"));
        };
        if parsed.iter().any(|(given, _)| *given == option.key) {
            return Err(format!("option `{key}` is given twice"));
        }
        let value = match option.kind {
            ItemOptionKind::Text => OptionValue::Text(value.to_owned()),
            ItemOptionKind::Bool => match value {
                "true" => OptionValue::Bool(true),
                "false" => OptionValue::Bool(false),
                _ => return Err(format!("option `{key}` expects true or false")),
            },
            ItemOptionKind::List if value.is_empty() => OptionValue::List(Vec::new()),
            ItemOptionKind::List => OptionValue::List(vec![value.to_owned()]),
        };
        parsed.push((option.key, value));
    }
    Ok(parsed)
}

/// Splits a `RUNEWARP_SERVICES` or `RUNEWARP_RELAY_TUNNELS` value into items on whitespace and
/// newlines, so Compose block scalars work.
pub(crate) fn split_items(value: &str) -> Vec<String> {
    value.split_whitespace().map(str::to_owned).collect()
}

#[cfg(test)]
mod tests {
    use super::{CompactItem, ItemShape, OptionValue, parse_compact_item, split_items};
    use crate::config::keys::{ItemOption, ItemOptionKind};

    const OPTIONS: &[ItemOption] = &[
        ItemOption {
            key: "networks",
            kind: ItemOptionKind::List,
        },
        ItemOption {
            key: "redirect",
            kind: ItemOptionKind::Bool,
        },
        ItemOption {
            key: "file",
            kind: ItemOptionKind::Text,
        },
    ];

    const SHAPE: ItemShape = ItemShape {
        usage: "NAME=VALUE",
        name: "name",
        value: "value",
    };

    fn parse(item: &str) -> Result<CompactItem, String> {
        parse_compact_item(item, OPTIONS, SHAPE)
    }

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|&value| value.to_owned()).collect()
    }

    #[test]
    fn pieces_without_equals_continue_the_list_before_them() -> Result<(), String> {
        let item = parse("a,b=1,2,networks=10.0.0.0/8,192.168.0.0/16,redirect=false")?;
        assert_eq!(item.names, strings(&["a", "b"]));
        assert_eq!(item.values, strings(&["1", "2"]));
        assert_eq!(
            item.option("networks"),
            Some(&OptionValue::List(strings(&[
                "10.0.0.0/8",
                "192.168.0.0/16"
            ])))
        );
        assert_eq!(item.option("redirect"), Some(&OptionValue::Bool(false)));
        Ok(())
    }

    #[test]
    fn an_empty_list_option_is_an_empty_list_and_an_omitted_one_is_unset() -> Result<(), String> {
        let empty = parse("a=1,networks=")?;
        assert_eq!(
            empty.option("networks"),
            Some(&OptionValue::List(Vec::new()))
        );
        let omitted = parse("a=1")?;
        assert_eq!(omitted.option("networks"), None);
        assert_eq!(
            parse("a=1,networks=,10.0.0.0/8"),
            Err("stray `10.0.0.0/8` after empty option `networks=`; an empty value is an empty list".to_owned())
        );
        Ok(())
    }

    #[test]
    fn malformed_items_are_rejected_with_a_reason() {
        let cases = [
            ("a", "expected NAME=VALUE"),
            ("=1", "empty name before `=`"),
            ("a=", "missing value after `=`"),
            ("a,,b=1", "empty piece between commas"),
            (
                "a=1,file=x,y",
                "stray `y` after option `file`, which takes one value",
            ),
            (
                "a=1,redirect=yes",
                "option `redirect` expects true or false",
            ),
            ("a=1,file=x,file=y", "option `file` is given twice"),
            (
                "a=1,colour=red",
                "unknown option `colour`; expected one of networks, redirect, file",
            ),
            (
                "a=1,file=x=y",
                "option values cannot contain `=`: `file=x=y`",
            ),
            ("a=1=2", "values cannot contain `=`: `1=2`"),
            ("a=1 b=2", "values cannot contain whitespace"),
            (
                "a=1?x",
                "`?` is not accepted; add options as ,key=value and keep shell metacharacters out of values",
            ),
        ];
        for (item, reason) in cases {
            assert_eq!(parse(item), Err(reason.to_owned()), "{item}");
        }
    }

    #[test]
    fn variable_items_split_on_spaces_and_newlines() {
        assert_eq!(
            split_items("  a=1\n\tb=2,c=3   d=4\n"),
            strings(&["a=1", "b=2,c=3", "d=4"])
        );
        assert!(split_items(" \n ").is_empty());
    }
}
