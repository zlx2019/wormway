//! The parameters of a query, as forms and links write them.

use std::borrow::Cow;

use super::path::decode;

/// Returns the names and values of the parameters of `query`, such as `a=1&b=x+y`, in order,
/// with `%XX` and `+`, which stands for a space, decoded. A parameter without `=` has an empty
/// value.
pub fn params(query: &[u8]) -> impl Iterator<Item = (Cow<'_, [u8]>, Cow<'_, [u8]>)> {
    query
        .split(|&b| b == b'&')
        .filter(|param| !param.is_empty())
        .map(|param| {
            let (name, value) = split(param);
            (plain(name), plain(value))
        })
}

/// Returns the value of the first parameter of `query` called `name`, as sent.
pub fn raw_param<'a>(query: &'a [u8], name: &str) -> Option<&'a [u8]> {
    query
        .split(|&b| b == b'&')
        .map(split)
        .find(|(param, _)| *plain(param) == *name.as_bytes())
        .map(|(_, value)| value)
}

/// Splits `param` at its first `=`.
fn split(param: &[u8]) -> (&[u8], &[u8]) {
    match param.iter().position(|&b| b == b'=') {
        Some(at) => (&param[..at], &param[at + 1..]),
        None => (param, b""),
    }
}

/// Decodes the name or the value of a parameter.
fn plain(text: &[u8]) -> Cow<'_, [u8]> {
    if !text.iter().any(|b| matches!(b, b'%' | b'+')) {
        return Cow::Borrowed(text);
    }
    let spaced: Vec<u8> = text
        .iter()
        .map(|&b| if b == b'+' { b' ' } else { b })
        .collect();
    Cow::Owned(decode(&spaced))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parameters come in order, decoded; those without a value have an empty one.
    #[test]
    fn splits_queries() {
        let read = |query: &str| -> Vec<(String, String)> {
            params(query.as_bytes())
                .map(|(name, value)| {
                    let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
                    (text(&name), text(&value))
                })
                .collect()
        };
        let pairs = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
            pairs
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect()
        };
        assert_eq!(read(""), []);
        assert_eq!(
            read("a=1&b=2&a=3"),
            pairs(&[("a", "1"), ("b", "2"), ("a", "3")])
        );
        assert_eq!(
            read("q=x+y%2Bz&%61=%E4%BD%A0&&flag&e=&u=a=b"),
            pairs(&[
                ("q", "x y+z"),
                ("a", "你"),
                ("flag", ""),
                ("e", ""),
                ("u", "a=b"),
            ])
        );
    }

    /// A single parameter comes as sent, found by its decoded name.
    #[test]
    fn finds_raw_values() {
        let query = b"a=1&my%20name=x+y%2B&a=2&flag";
        assert_eq!(raw_param(query, "my name"), Some(&b"x+y%2B"[..]));
        assert_eq!(raw_param(query, "a"), Some(&b"1"[..]));
        assert_eq!(raw_param(query, "flag"), Some(&b""[..]));
        assert_eq!(raw_param(query, "b"), None);
    }
}
