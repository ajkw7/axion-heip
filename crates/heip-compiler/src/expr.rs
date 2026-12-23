//! A small hand-rolled recursive-descent parser for arithmetic
//! expressions over named variables, e.g. `((a * x) + b)^2 + c`. No
//! external parser-combinator crate — the grammar is tiny (numbers,
//! identifiers, `+ - * ^`, unary minus, parens) and matches this
//! project's existing convention of hand-rolling small, fully-owned
//! formats rather than pulling in a dependency for them.

use std::fmt;

#[derive(Debug, Clone)]
pub enum Expr {
    Var(String),
    Num(f64),
    Add(Box<Expr>, Box<Expr>),
    Sub(Box<Expr>, Box<Expr>),
    Mul(Box<Expr>, Box<Expr>),
    Pow(Box<Expr>, u32),
    Neg(Box<Expr>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct ParseError(pub String);

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "parse error: {}", self.0)
    }
}
impl std::error::Error for ParseError {}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Num(f64),
    Ident(String),
    Plus,
    Minus,
    Star,
    Caret,
    LParen,
    RParen,
}

fn tokenize(src: &str) -> Result<Vec<Token>, ParseError> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            ' ' | '\t' | '\n' | '\r' => i += 1,
            '+' => {
                tokens.push(Token::Plus);
                i += 1;
            }
            '-' => {
                tokens.push(Token::Minus);
                i += 1;
            }
            '*' => {
                tokens.push(Token::Star);
                i += 1;
            }
            '^' => {
                tokens.push(Token::Caret);
                i += 1;
            }
            '(' => {
                tokens.push(Token::LParen);
                i += 1;
            }
            ')' => {
                tokens.push(Token::RParen);
                i += 1;
            }
            c if c.is_ascii_digit() || c == '.' => {
                let start = i;
                while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') {
                    i += 1;
                }
                let text: String = chars[start..i].iter().collect();
                let n = text
                    .parse::<f64>()
                    .map_err(|_| ParseError(format!("invalid number '{text}'")))?;
                tokens.push(Token::Num(n));
            }
            c if c.is_alphabetic() || c == '_' => {
                let start = i;
                while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_') {
                    i += 1;
                }
                tokens.push(Token::Ident(chars[start..i].iter().collect()));
            }
            other => return Err(ParseError(format!("unexpected character '{other}'"))),
        }
    }
    Ok(tokens)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }
    fn next(&mut self) -> Option<Token> {
        let t = self.tokens.get(self.pos).cloned();
        self.pos += 1;
        t
    }
    fn expect(&mut self, t: &Token) -> Result<(), ParseError> {
        match self.next() {
            Some(ref got) if got == t => Ok(()),
            got => Err(ParseError(format!("expected {t:?}, got {got:?}"))),
        }
    }

    // expr := term (('+' | '-') term)*
    fn parse_expr(&mut self) -> Result<Expr, ParseError> {
        let mut lhs = self.parse_term()?;
        loop {
            match self.peek() {
                Some(Token::Plus) => {
                    self.next();
                    let rhs = self.parse_term()?;
                    lhs = Expr::Add(Box::new(lhs), Box::new(rhs));
                }
                Some(Token::Minus) => {
                    self.next();
                    let rhs = self.parse_term()?;
                    lhs = Expr::Sub(Box::new(lhs), Box::new(rhs));
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    // term := power ('*' power)*
    fn parse_term(&mut self) -> Result<Expr, ParseError> {
        let mut lhs = self.parse_power()?;
        while let Some(Token::Star) = self.peek() {
            self.next();
            let rhs = self.parse_power()?;
            lhs = Expr::Mul(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    // power := unary ('^' UINT)?
    fn parse_power(&mut self) -> Result<Expr, ParseError> {
        let base = self.parse_unary()?;
        if let Some(Token::Caret) = self.peek() {
            self.next();
            match self.next() {
                Some(Token::Num(n)) if n >= 0.0 && n.fract() == 0.0 && n <= u32::MAX as f64 => {
                    Ok(Expr::Pow(Box::new(base), n as u32))
                }
                other => Err(ParseError(format!(
                    "expected a non-negative integer exponent after '^', got {other:?}"
                ))),
            }
        } else {
            Ok(base)
        }
    }

    // unary := '-' unary | atom
    fn parse_unary(&mut self) -> Result<Expr, ParseError> {
        if let Some(Token::Minus) = self.peek() {
            self.next();
            return Ok(Expr::Neg(Box::new(self.parse_unary()?)));
        }
        self.parse_atom()
    }

    // atom := NUM | IDENT | '(' expr ')'
    fn parse_atom(&mut self) -> Result<Expr, ParseError> {
        match self.next() {
            Some(Token::Num(n)) => Ok(Expr::Num(n)),
            Some(Token::Ident(name)) => Ok(Expr::Var(name)),
            Some(Token::LParen) => {
                let e = self.parse_expr()?;
                self.expect(&Token::RParen)?;
                Ok(e)
            }
            other => Err(ParseError(format!(
                "expected a number, identifier, or '(', got {other:?}"
            ))),
        }
    }
}

pub fn parse(src: &str) -> Result<Expr, ParseError> {
    let tokens = tokenize(src)?;
    let mut parser = Parser { tokens, pos: 0 };
    let expr = parser.parse_expr()?;
    if parser.pos != parser.tokens.len() {
        return Err(ParseError(format!(
            "unexpected trailing input at token {}",
            parser.pos
        )));
    }
    Ok(expr)
}

/// Reference plaintext evaluator — the ground truth every backend's
/// output gets checked against.
pub fn eval_plaintext(
    expr: &Expr,
    bindings: &std::collections::HashMap<String, f64>,
) -> Result<f64, ParseError> {
    Ok(match expr {
        Expr::Var(name) => *bindings
            .get(name)
            .ok_or_else(|| ParseError(format!("unbound variable '{name}'")))?,
        Expr::Num(n) => *n,
        Expr::Add(a, b) => eval_plaintext(a, bindings)? + eval_plaintext(b, bindings)?,
        Expr::Sub(a, b) => eval_plaintext(a, bindings)? - eval_plaintext(b, bindings)?,
        Expr::Mul(a, b) => eval_plaintext(a, bindings)? * eval_plaintext(b, bindings)?,
        Expr::Pow(a, n) => eval_plaintext(a, bindings)?.powi(*n as i32),
        Expr::Neg(a) => -eval_plaintext(a, bindings)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn bindings(pairs: &[(&str, f64)]) -> HashMap<String, f64> {
        pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
    }

    #[test]
    fn parses_and_evaluates_the_readme_example() {
        // y = ((a * x) + b)^2 + c
        let expr = parse("((a * x) + b)^2 + c").unwrap();
        let b = bindings(&[("a", 2.0), ("x", 3.0), ("b", 1.0), ("c", 5.0)]);
        let y = eval_plaintext(&expr, &b).unwrap();
        // ((2*3)+1)^2 + 5 = (7)^2 + 5 = 49 + 5 = 54
        assert_eq!(y, 54.0);
    }

    #[test]
    fn respects_operator_precedence() {
        let expr = parse("2 + 3 * 4").unwrap();
        assert_eq!(eval_plaintext(&expr, &HashMap::new()).unwrap(), 14.0);
    }

    #[test]
    fn unary_minus_binds_tighter_than_power() {
        // -2^2 should be -(2^2) = -4 under this grammar since Neg wraps
        // parse_unary which itself calls parse_atom, not parse_power — so
        // actually here unary applies to the atom `2`, then `^2` applies
        // to the negated result: (-2)^2 = 4. Document the actual, tested
        // behavior rather than assume a convention.
        let expr = parse("-2^2").unwrap();
        assert_eq!(eval_plaintext(&expr, &HashMap::new()).unwrap(), 4.0);
    }

    #[test]
    fn rejects_unbalanced_parens() {
        assert!(parse("(1 + 2").is_err());
    }
}
