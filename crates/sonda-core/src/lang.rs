use serde::Serialize;
use std::path::Path;
use tree_sitter::Language;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    JavaScript,
    TypeScript,
    Tsx,
    Python,
    Java,
    C,
    Cpp,
    CSharp,
    Rust,
    Go,
    Php,
    Ruby,
}

pub(crate) const JS_TS: &[Lang] = &[Lang::JavaScript, Lang::TypeScript, Lang::Tsx];
pub(crate) const TS: &[Lang] = &[Lang::TypeScript, Lang::Tsx];
/// The grammars that parse JSX: `.ts` files can't contain it.
pub(crate) const JSX: &[Lang] = &[Lang::JavaScript, Lang::Tsx];
pub(crate) const PYTHON: &[Lang] = &[Lang::Python];
pub(crate) const JAVA: &[Lang] = &[Lang::Java];
pub(crate) const C_CPP: &[Lang] = &[Lang::C, Lang::Cpp];
pub(crate) const C_ONLY: &[Lang] = &[Lang::C];
pub(crate) const CPP_ONLY: &[Lang] = &[Lang::Cpp];
pub(crate) const CSHARP: &[Lang] = &[Lang::CSharp];
pub(crate) const RUST: &[Lang] = &[Lang::Rust];
pub(crate) const GO: &[Lang] = &[Lang::Go];
pub(crate) const PHP: &[Lang] = &[Lang::Php];
pub(crate) const RUBY: &[Lang] = &[Lang::Ruby];
/// Every language but Rust, for the `common/` rules SonarQube has no Rust key for.
pub(crate) const NOT_RUST: &[Lang] = &[
    Lang::JavaScript,
    Lang::TypeScript,
    Lang::Tsx,
    Lang::Python,
    Lang::Java,
    Lang::C,
    Lang::Cpp,
    Lang::CSharp,
    Lang::Go,
    Lang::Php,
    Lang::Ruby,
];
/// Every supported language.
pub const ALL: &[Lang] = &[
    Lang::JavaScript,
    Lang::TypeScript,
    Lang::Tsx,
    Lang::Python,
    Lang::Java,
    Lang::C,
    Lang::Cpp,
    Lang::CSharp,
    Lang::Rust,
    Lang::Go,
    Lang::Php,
    Lang::Ruby,
];

impl Lang {
    /// Detects the language from the file extension. `.h` is C here; a scan
    /// reads a `.h` written in C++ as C++ when the project has C++ sources.
    pub fn from_path(path: &Path) -> Option<Lang> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        Some(match ext.as_str() {
            "js" | "mjs" | "cjs" | "jsx" => Lang::JavaScript,
            // A Vue single-file component: its <script> blocks, read as TypeScript.
            "ts" | "mts" | "cts" | "vue" => Lang::TypeScript,
            "tsx" => Lang::Tsx,
            "py" | "pyi" => Lang::Python,
            "java" => Lang::Java,
            "c" | "h" => Lang::C,
            "cc" | "cpp" | "cxx" | "c++" | "hpp" | "hh" | "hxx" => Lang::Cpp,
            "cs" => Lang::CSharp,
            "rs" => Lang::Rust,
            "go" => Lang::Go,
            "php" | "phtml" | "php3" | "php4" | "php5" | "php7" | "phps" => Lang::Php,
            "rb" | "rake" | "gemspec" | "ru" => Lang::Ruby,
            _ => return None,
        })
    }

    /// Position in `ALL`, a stable one-byte encoding.
    pub(crate) fn index(self) -> u8 {
        self as u8
    }

    pub(crate) fn from_index(index: u8) -> Option<Lang> {
        ALL.get(usize::from(index)).copied()
    }

    pub fn name(self) -> &'static str {
        match self {
            Lang::JavaScript => "javascript",
            Lang::TypeScript => "typescript",
            Lang::Tsx => "tsx",
            Lang::Python => "python",
            Lang::Java => "java",
            Lang::C => "c",
            Lang::Cpp => "cpp",
            Lang::CSharp => "csharp",
            Lang::Rust => "rust",
            Lang::Go => "go",
            Lang::Php => "php",
            Lang::Ruby => "ruby",
        }
    }

    pub(crate) fn grammar(self) -> Language {
        match self {
            Lang::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
            Lang::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            Lang::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            Lang::Python => tree_sitter_python::LANGUAGE.into(),
            Lang::Java => tree_sitter_java::LANGUAGE.into(),
            Lang::C => tree_sitter_c::LANGUAGE.into(),
            Lang::Cpp => tree_sitter_cpp::LANGUAGE.into(),
            Lang::CSharp => tree_sitter_c_sharp::LANGUAGE.into(),
            Lang::Rust => tree_sitter_rust::LANGUAGE.into(),
            Lang::Go => tree_sitter_go::LANGUAGE.into(),
            // PHP in HTML, as a `.php` file has it: the text outside `<?php ?>`
            // is a node of its own.
            Lang::Php => tree_sitter_php::LANGUAGE_PHP.into(),
            Lang::Ruby => tree_sitter_ruby::LANGUAGE.into(),
        }
    }

    pub(crate) fn syntax(self) -> &'static Syntax {
        match self {
            Lang::JavaScript | Lang::TypeScript | Lang::Tsx => &JS_SYNTAX,
            Lang::Python => &PYTHON_SYNTAX,
            Lang::Java => &JAVA_SYNTAX,
            Lang::C | Lang::Cpp => &C_SYNTAX,
            Lang::CSharp => &CSHARP_SYNTAX,
            Lang::Rust => &RUST_SYNTAX,
            Lang::Go => &GO_SYNTAX,
            Lang::Php => &PHP_SYNTAX,
            Lang::Ruby => &RUBY_SYNTAX,
        }
    }
}

/// The category a leaf token normalizes to for fuzzy duplication matching
/// (ADR-0042). Keywords, operators, punctuation and structural tokens are
/// not listed and stay as written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokenClass {
    Identifier,
    String,
    Number,
    Char,
    Boolean,
    Null,
    Regex,
    Symbol,
}

impl TokenClass {
    /// The fixed text whose hash replaces a normalized literal or identifier.
    /// Each category is distinct, so a string never matches a number.
    pub(crate) fn placeholder(self) -> &'static str {
        match self {
            TokenClass::Identifier => "<identifier>",
            TokenClass::String => "<string>",
            TokenClass::Number => "<number>",
            TokenClass::Char => "<char>",
            TokenClass::Boolean => "<boolean>",
            TokenClass::Null => "<null>",
            TokenClass::Regex => "<regex>",
            TokenClass::Symbol => "<symbol>",
        }
    }
}

/// Per-language node kinds used by the structural checks and metrics.
/// `if_statement`, `else_clause` and `elif_clause` are handled specially
/// by the complexity walker and are not listed here.
pub(crate) struct Syntax {
    /// Nodes measured as functions (complexity, length, parameters).
    pub(crate) functions: &'static [&'static str],
    /// Nodes whose complexity is measured on its own but that aren't counted
    /// as functions (Rust's closures, which SonarQube adds to complexity only).
    pub(crate) closures: &'static [&'static str],
    /// Whether a `_ =>` arm is a default case, which costs no cyclomatic
    /// complexity: C#'s discard is, Rust's wildcard isn't.
    pub(crate) wildcard_arm_is_default: bool,
    /// Whether `||` sequences add nothing to cognitive complexity.
    /// SonarQube's JavaScript and TypeScript analyzer counts `&&` and not
    /// `||`, measured on SonarQube 26.7 (docs/sonar-parity/differences.md);
    /// its other analyzers count both, as the specification does.
    pub(crate) cognitive_skips_or: bool,
    /// Whether the file's cognitive complexity counts a function nested in
    /// another (a callback) one level deeper, as SonarQube's JavaScript and
    /// TypeScript analyzer measures it, except directly in an outermost
    /// function with no structure of its own (a wrapper). Each function's
    /// own score, which the rule checks, stays flat either way.
    pub(crate) file_cognitive_nests_functions: bool,
    /// Whether a function's cognitive complexity, for the rule and the file,
    /// includes the functions nested in it, each one level deeper unless the
    /// function around it only wraps them (defines them and returns one), and
    /// nested functions aren't scored on their own: SonarQube's Python
    /// analyzer, measured on SonarQube 26.7 (docs/sonar-parity/differences.md).
    pub(crate) cognitive_includes_nested_functions: bool,
    /// The most parameters a function has before common/too-many-parameters
    /// reports it, unless `thresholds.parameters` says otherwise: SonarQube's
    /// defaults, 13 in Python and 7 elsewhere.
    pub(crate) max_parameters: u32,
    /// The cognitive complexity a function may have before
    /// common/cognitive-complexity reports it, unless
    /// `thresholds.cognitive_complexity` says otherwise: SonarQube's
    /// defaults, 25 in C and C++ and 15 elsewhere.
    pub(crate) max_cognitive: u32,
    /// A method's first parameter that isn't counted: Python's `self`, `cls`.
    pub(crate) receivers: &'static [&'static str],
    /// Loops, catches and ternaries: +1 cyclomatic, +1 (+nesting) cognitive.
    pub(crate) branches: &'static [&'static str],
    /// Switch/match constructs: +1 (+nesting) cognitive once per switch, and
    /// no cyclomatic of their own (their cases add it).
    pub(crate) switches: &'static [&'static str],
    /// Switch cases: +1 cyclomatic each (default cases excluded).
    pub(crate) cases: &'static [&'static str],
    pub(crate) comments: &'static [&'static str],
    /// Subtrees left out of duplication detection (imports and the like).
    pub(crate) dup_ignore: &'static [&'static str],
    /// Leaf token kinds that fuzzy matching normalizes, and their category.
    pub(crate) token_kinds: &'static [(&'static str, TokenClass)],
}

static JS_SYNTAX: Syntax = Syntax {
    functions: &[
        "function_declaration",
        "function_expression",
        "generator_function_declaration",
        "generator_function",
        "arrow_function",
        "method_definition",
    ],
    closures: &[],
    wildcard_arm_is_default: false,
    cognitive_skips_or: true,
    file_cognitive_nests_functions: true,
    cognitive_includes_nested_functions: false,
    max_parameters: 7,
    max_cognitive: 15,
    receivers: &[],
    branches: &[
        "for_statement",
        "for_in_statement",
        "while_statement",
        "do_statement",
        "catch_clause",
        "ternary_expression",
    ],
    switches: &["switch_statement"],
    cases: &["switch_case"],
    comments: &["comment"],
    dup_ignore: &["import_statement"],
    token_kinds: &[
        ("identifier", TokenClass::Identifier),
        ("property_identifier", TokenClass::Identifier),
        ("private_property_identifier", TokenClass::Identifier),
        ("shorthand_property_identifier", TokenClass::Identifier),
        (
            "shorthand_property_identifier_pattern",
            TokenClass::Identifier,
        ),
        ("statement_identifier", TokenClass::Identifier),
        ("type_identifier", TokenClass::Identifier),
        ("string_fragment", TokenClass::String),
        ("escape_sequence", TokenClass::String),
        ("html_character_reference", TokenClass::String),
        ("jsx_text", TokenClass::String),
        ("number", TokenClass::Number),
        ("true", TokenClass::Boolean),
        ("false", TokenClass::Boolean),
        ("null", TokenClass::Null),
        ("regex_pattern", TokenClass::Regex),
        ("regex_flags", TokenClass::Regex),
    ],
};

static PYTHON_SYNTAX: Syntax = Syntax {
    functions: &["function_definition"],
    closures: &[],
    wildcard_arm_is_default: false,
    cognitive_skips_or: false,
    file_cognitive_nests_functions: false,
    cognitive_includes_nested_functions: true,
    max_parameters: 13,
    max_cognitive: 15,
    receivers: &["self", "cls"],
    branches: &[
        "for_statement",
        "while_statement",
        "except_clause",
        "conditional_expression",
    ],
    // SonarQube's Python analyzer gives match nothing (measured, 26.7).
    switches: &[],
    cases: &["case_clause"],
    comments: &["comment"],
    dup_ignore: &[
        "import_statement",
        "import_from_statement",
        "future_import_statement",
    ],
    token_kinds: &[
        ("identifier", TokenClass::Identifier),
        ("string_content", TokenClass::String),
        ("escape_sequence", TokenClass::String),
        ("escape_interpolation", TokenClass::String),
        ("integer", TokenClass::Number),
        ("float", TokenClass::Number),
        ("true", TokenClass::Boolean),
        ("false", TokenClass::Boolean),
        ("none", TokenClass::Null),
    ],
};

static JAVA_SYNTAX: Syntax = Syntax {
    functions: &[
        "method_declaration",
        "constructor_declaration",
        "compact_constructor_declaration",
        "lambda_expression",
    ],
    closures: &[],
    wildcard_arm_is_default: false,
    cognitive_skips_or: false,
    file_cognitive_nests_functions: false,
    cognitive_includes_nested_functions: false,
    max_parameters: 7,
    max_cognitive: 15,
    receivers: &[],
    branches: &[
        "for_statement",
        "enhanced_for_statement",
        "while_statement",
        "do_statement",
        "catch_clause",
        "ternary_expression",
    ],
    switches: &["switch_expression"],
    cases: &["switch_label"],
    comments: &["line_comment", "block_comment"],
    dup_ignore: &["import_declaration", "package_declaration"],
    token_kinds: &[
        ("identifier", TokenClass::Identifier),
        ("type_identifier", TokenClass::Identifier),
        ("string_fragment", TokenClass::String),
        ("multiline_string_fragment", TokenClass::String),
        ("escape_sequence", TokenClass::String),
        ("decimal_integer_literal", TokenClass::Number),
        ("hex_integer_literal", TokenClass::Number),
        ("binary_integer_literal", TokenClass::Number),
        ("octal_integer_literal", TokenClass::Number),
        ("decimal_floating_point_literal", TokenClass::Number),
        ("hex_floating_point_literal", TokenClass::Number),
        ("character_literal", TokenClass::Char),
        ("true", TokenClass::Boolean),
        ("false", TokenClass::Boolean),
        ("null_literal", TokenClass::Null),
    ],
};

static C_SYNTAX: Syntax = Syntax {
    functions: &["function_definition"],
    // A C++ lambda is part of its function, one level deeper (as SonarCloud
    // counts it).
    closures: &["lambda_expression"],
    wildcard_arm_is_default: false,
    cognitive_skips_or: false,
    file_cognitive_nests_functions: false,
    cognitive_includes_nested_functions: false,
    max_parameters: 7,
    max_cognitive: 25,
    receivers: &[],
    branches: &[
        "for_statement",
        "for_range_loop",
        "while_statement",
        "do_statement",
        "catch_clause",
        "conditional_expression",
    ],
    switches: &["switch_statement"],
    cases: &["case_statement"],
    comments: &["comment"],
    dup_ignore: &["preproc_include"],
    token_kinds: &[
        ("identifier", TokenClass::Identifier),
        ("field_identifier", TokenClass::Identifier),
        ("type_identifier", TokenClass::Identifier),
        ("namespace_identifier", TokenClass::Identifier),
        ("statement_identifier", TokenClass::Identifier),
        ("string_content", TokenClass::String),
        ("raw_string_content", TokenClass::String),
        ("raw_string_delimiter", TokenClass::String),
        ("escape_sequence", TokenClass::String),
        ("number_literal", TokenClass::Number),
        ("character", TokenClass::Char),
        ("true", TokenClass::Boolean),
        ("false", TokenClass::Boolean),
        ("null", TokenClass::Null),
        ("nullptr", TokenClass::Null),
    ],
};

static CSHARP_SYNTAX: Syntax = Syntax {
    functions: &[
        "method_declaration",
        "constructor_declaration",
        "destructor_declaration",
        "operator_declaration",
        "conversion_operator_declaration",
        "accessor_declaration",
        "local_function_statement",
        "lambda_expression",
        "anonymous_method_expression",
    ],
    closures: &[],
    wildcard_arm_is_default: true,
    cognitive_skips_or: false,
    file_cognitive_nests_functions: false,
    cognitive_includes_nested_functions: false,
    max_parameters: 7,
    max_cognitive: 15,
    receivers: &[],
    branches: &[
        "for_statement",
        "foreach_statement",
        "while_statement",
        "do_statement",
        "catch_clause",
        "conditional_expression",
    ],
    switches: &["switch_statement", "switch_expression"],
    cases: &["switch_section", "switch_expression_arm"],
    comments: &["comment"],
    dup_ignore: &["using_directive", "extern_alias_directive"],
    token_kinds: &[
        ("identifier", TokenClass::Identifier),
        ("string_content", TokenClass::String),
        ("string_literal_content", TokenClass::String),
        ("raw_string_content", TokenClass::String),
        ("escape_sequence", TokenClass::String),
        ("verbatim_string_literal", TokenClass::String),
        ("integer_literal", TokenClass::Number),
        ("real_literal", TokenClass::Number),
        ("character_literal_content", TokenClass::Char),
        ("true", TokenClass::Boolean),
        ("false", TokenClass::Boolean),
        ("boolean_literal", TokenClass::Boolean),
        ("null_literal", TokenClass::Null),
    ],
};

static RUST_SYNTAX: Syntax = Syntax {
    functions: &["function_item"],
    closures: &["closure_expression"],
    wildcard_arm_is_default: false,
    cognitive_skips_or: false,
    file_cognitive_nests_functions: false,
    cognitive_includes_nested_functions: false,
    max_parameters: 7,
    max_cognitive: 15,
    receivers: &[],
    branches: &["for_expression", "while_expression"],
    // `loop` has no condition, so no decision: it only nests, like a match.
    switches: &["match_expression", "loop_expression"],
    cases: &["match_arm"],
    comments: &["line_comment", "block_comment"],
    dup_ignore: &["use_declaration", "extern_crate_declaration"],
    token_kinds: &[
        ("identifier", TokenClass::Identifier),
        ("field_identifier", TokenClass::Identifier),
        ("type_identifier", TokenClass::Identifier),
        ("shorthand_field_identifier", TokenClass::Identifier),
        ("metavariable", TokenClass::Identifier),
        ("string_content", TokenClass::String),
        ("escape_sequence", TokenClass::String),
        ("integer_literal", TokenClass::Number),
        ("float_literal", TokenClass::Number),
        ("char_literal", TokenClass::Char),
        ("true", TokenClass::Boolean),
        ("false", TokenClass::Boolean),
        ("boolean_literal", TokenClass::Boolean),
    ],
};

static GO_SYNTAX: Syntax = Syntax {
    functions: &["function_declaration", "method_declaration", "func_literal"],
    closures: &[],
    wildcard_arm_is_default: false,
    cognitive_skips_or: false,
    file_cognitive_nests_functions: false,
    cognitive_includes_nested_functions: false,
    max_parameters: 7,
    max_cognitive: 15,
    receivers: &[],
    // `for` is Go's only loop. A `select` is a switch of its own.
    branches: &["for_statement"],
    switches: &[
        "expression_switch_statement",
        "type_switch_statement",
        "select_statement",
    ],
    cases: &["expression_case", "type_case", "communication_case"],
    comments: &["comment"],
    dup_ignore: &["import_declaration", "package_clause"],
    token_kinds: &[
        ("identifier", TokenClass::Identifier),
        ("field_identifier", TokenClass::Identifier),
        ("package_identifier", TokenClass::Identifier),
        ("type_identifier", TokenClass::Identifier),
        ("label_name", TokenClass::Identifier),
        ("interpreted_string_literal_content", TokenClass::String),
        ("raw_string_literal_content", TokenClass::String),
        ("escape_sequence", TokenClass::String),
        ("int_literal", TokenClass::Number),
        ("float_literal", TokenClass::Number),
        ("imaginary_literal", TokenClass::Number),
        ("rune_literal", TokenClass::Char),
        ("true", TokenClass::Boolean),
        ("false", TokenClass::Boolean),
        ("nil", TokenClass::Null),
    ],
};

static PHP_SYNTAX: Syntax = Syntax {
    functions: &[
        "function_definition",
        "method_declaration",
        "anonymous_function",
        "arrow_function",
    ],
    closures: &[],
    wildcard_arm_is_default: false,
    cognitive_skips_or: false,
    file_cognitive_nests_functions: false,
    cognitive_includes_nested_functions: false,
    max_parameters: 7,
    max_cognitive: 15,
    receivers: &[],
    branches: &[
        "for_statement",
        "foreach_statement",
        "while_statement",
        "do_statement",
        "catch_clause",
        "conditional_expression",
    ],
    switches: &["switch_statement", "match_expression"],
    // A `default` arm adds nothing: it isn't one of these.
    cases: &["case_statement", "match_conditional_expression"],
    comments: &["comment"],
    dup_ignore: &["namespace_use_declaration", "namespace_definition"],
    token_kinds: &[
        ("name", TokenClass::Identifier),
        ("string_content", TokenClass::String),
        ("nowdoc_string", TokenClass::String),
        ("escape_sequence", TokenClass::String),
        ("integer", TokenClass::Number),
        ("float", TokenClass::Number),
        ("boolean", TokenClass::Boolean),
        ("null", TokenClass::Null),
    ],
};

static RUBY_SYNTAX: Syntax = Syntax {
    functions: &["method", "singleton_method"],
    // A block, a `do` block and a lambda are part of the method around them.
    closures: &["block", "do_block", "lambda"],
    wildcard_arm_is_default: false,
    cognitive_skips_or: false,
    file_cognitive_nests_functions: false,
    cognitive_includes_nested_functions: false,
    max_parameters: 7,
    max_cognitive: 15,
    receivers: &[],
    // `if`, `unless` and `elsif` are walked as ifs; these are the others,
    // with the modifier forms (`x if y`, `x while y`).
    branches: &[
        "for",
        "while",
        "until",
        "while_modifier",
        "until_modifier",
        "if_modifier",
        "unless_modifier",
        "rescue",
        "rescue_modifier",
        "conditional",
    ],
    switches: &["case", "case_match"],
    // An `else` adds nothing: it isn't one of these.
    cases: &["when", "in_clause"],
    comments: &["comment"],
    dup_ignore: &[],
    token_kinds: &[
        ("identifier", TokenClass::Identifier),
        ("constant", TokenClass::Identifier),
        ("instance_variable", TokenClass::Identifier),
        ("class_variable", TokenClass::Identifier),
        ("global_variable", TokenClass::Identifier),
        ("string_content", TokenClass::String),
        ("heredoc_content", TokenClass::String),
        ("escape_sequence", TokenClass::String),
        ("integer", TokenClass::Number),
        ("float", TokenClass::Number),
        ("rational", TokenClass::Number),
        ("complex", TokenClass::Number),
        ("character", TokenClass::Char),
        ("true", TokenClass::Boolean),
        ("false", TokenClass::Boolean),
        ("nil", TokenClass::Null),
        ("simple_symbol", TokenClass::Symbol),
        ("hash_key_symbol", TokenClass::Symbol),
    ],
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_round_trips_through_all() {
        for (i, &lang) in ALL.iter().enumerate() {
            assert_eq!(usize::from(lang.index()), i);
            assert_eq!(Lang::from_index(lang.index()), Some(lang));
        }
        assert_eq!(Lang::from_index(ALL.len() as u8), None);
    }

    #[test]
    fn detects_languages_by_extension() {
        assert_eq!(Lang::from_path(Path::new("a/b.tsx")), Some(Lang::Tsx));
        assert_eq!(Lang::from_path(Path::new("x.PY")), Some(Lang::Python));
        assert_eq!(Lang::from_path(Path::new("x.hpp")), Some(Lang::Cpp));
        assert_eq!(Lang::from_path(Path::new("App.CS")), Some(Lang::CSharp));
        assert_eq!(Lang::from_path(Path::new("lib.rs")), Some(Lang::Rust));
        assert_eq!(Lang::from_path(Path::new("main.go")), Some(Lang::Go));
        assert_eq!(Lang::from_path(Path::new("index.PHP")), Some(Lang::Php));
        assert_eq!(Lang::from_path(Path::new("view.phtml")), Some(Lang::Php));
        assert_eq!(Lang::from_path(Path::new("app.RB")), Some(Lang::Ruby));
        assert_eq!(Lang::from_path(Path::new("a.gemspec")), Some(Lang::Ruby));
        assert_eq!(Lang::from_path(Path::new("Makefile")), None);
    }

    #[test]
    fn every_syntax_node_kind_exists_in_its_grammar() {
        for &lang in ALL {
            let syn = lang.syntax();
            let kinds = syn
                .functions
                .iter()
                .chain(syn.closures)
                .chain(syn.branches)
                .chain(syn.switches)
                .chain(syn.cases)
                .chain(syn.comments)
                .chain(syn.dup_ignore)
                .chain(syn.token_kinds.iter().map(|(kind, _)| kind));
            // A kind missing from one dialect (e.g. lambda_expression in C) is fine
            // as long as at least one language sharing this table knows it.
            for kind in kinds {
                let known = ALL
                    .iter()
                    .filter(|l| std::ptr::eq(l.syntax(), syn))
                    .any(|l| {
                        let grammar = l.grammar();
                        grammar.id_for_node_kind(kind, true) != 0
                            || grammar.id_for_node_kind(kind, false) != 0
                    });
                assert!(known, "{kind} unknown for {lang:?}");
            }
        }
    }
}
